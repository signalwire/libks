/*
 * Copyright (c) 2026 SignalWire, Inc
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

/*
 * The kJSON print functions must wipe every heap block that holds printed
 * JSON before they release it (libks local change in the bundled cJSON).
 *
 * The test compiles cJSON.c itself to reach the static global_hooks and
 * install its own allocator. It defines what libks2 gets as private
 * definitions. libks2 keeps its kJSON_* symbols hidden, so the copy compiled
 * here does not clash with it; in a KS_STATIC build hiding does not keep
 * them apart, but the test calls no libks2 function, so the archive adds no
 * second copy.
 */
#define CJSON_HIDE_SYMBOLS 1
#define CJSON_NESTING_LIMIT 64
#include "../src/include/cJSON/cJSON.c"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "tap.h"

#define SECRET "user:s3cret-Pa55"
#define SECRET_URL "https://" SECRET "@example.com/hook"
/* longer than the 256 byte work buffer of print(): the buffer grows once */
#define PAD_LENGTH 600

/* Each test block carries its size in a header, so a release can check the whole block. */
typedef union block_header {
	size_t size;
	/* keep the block after the header aligned as malloc's */
	long double align_long_double;
	long long align_long_long;
	void *align_pointer;
} block_header;

/* Checks and failure injection are on only around a kJSON_Print* call. */
static int armed;
/* fail the Nth allocate or reallocate call while armed (0: never) */
static int fail_at;
static int alloc_calls;
static int fired;
static int releases;
static int nonzero_releases;
static int last_release_nonzero;

static char pad[PAD_LENGTH + 1];
static char expected_unformatted[PAD_LENGTH + 128];
static char expected_formatted[PAD_LENGTH + 128];

static int block_is_zero(const unsigned char *bytes, size_t size)
{
	size_t i;

	for (i = 0; i < size; i++) {
		if (bytes[i] != 0) {
			return 0;
		}
	}

	return 1;
}

static int fail_now(void)
{
	if (!armed) {
		return 0;
	}

	alloc_calls++;
	if (alloc_calls == fail_at) {
		fired = 1;
		return 1;
	}

	return 0;
}

static void *raw_alloc(size_t size)
{
	block_header *header = malloc(sizeof(*header) + size);

	if (header == NULL) {
		return NULL;
	}

	header->size = size;
	return header + 1;
}

static void *test_malloc(size_t size)
{
	if (fail_now()) {
		return NULL;
	}

	return raw_alloc(size);
}

static void test_free(void *pointer)
{
	block_header *header;
	int nonzero;

	if (pointer == NULL) {
		return;
	}

	header = (block_header *)pointer - 1;
	if (armed) {
		nonzero = !block_is_zero(pointer, header->size);
		releases++;
		nonzero_releases += nonzero;
		last_release_nonzero = nonzero;
	}

	free(header);
}

/*
 * Worst-case model of realloc: every call moves the block (allocate, copy,
 * release the old block). On failure it returns NULL and leaves the old
 * block, like realloc.
 */
static void *test_moving_realloc(void *pointer, size_t size)
{
	block_header *header;
	void *moved;

	if (fail_now()) {
		return NULL;
	}

	moved = raw_alloc(size);
	if (moved == NULL) {
		return NULL;
	}

	if (pointer != NULL) {
		header = (block_header *)pointer - 1;
		memcpy(moved, pointer, header->size < size ? header->size : size);
		test_free(pointer);
	}

	return moved;
}

static void install_hooks(int moving_realloc)
{
	kJSON_Hooks hooks = { test_malloc, test_free };

	kJSON_InitHooks(&hooks);
	if (moving_realloc) {
		/* the default hooks use realloc; kJSON_InitHooks can't install a custom one */
		global_hooks.reallocate = test_moving_realloc;
	}
}

static void begin_print(int fail_at_call)
{
	fail_at = fail_at_call;
	alloc_calls = 0;
	fired = 0;
	releases = 0;
	nonzero_releases = 0;
	last_release_nonzero = 0;
	armed = 1;
}

static void end_print(void)
{
	armed = 0;
}

/* {"url": SECRET_URL, "pad": pad}, with an item of invalid type after them if asked */
static kJSON *secret_tree(int add_invalid)
{
	kJSON *root = kJSON_CreateObject();
	kJSON *invalid = NULL;

	if (root == NULL) {
		BAIL_OUT("kJSON_CreateObject failed");
	}

	if (kJSON_AddStringToObject(root, "url", SECRET_URL) == NULL || kJSON_AddStringToObject(root, "pad", pad) == NULL) {
		BAIL_OUT("kJSON_AddStringToObject failed");
	}

	if (add_invalid) {
		invalid = kJSON_CreateNull();
		if (invalid == NULL) {
			BAIL_OUT("kJSON_CreateNull failed");
		}
		invalid->type = kJSON_Invalid;
		if (!kJSON_AddItemToObject(root, "bad", invalid)) {
			BAIL_OUT("kJSON_AddItemToObject failed");
		}
	}

	return root;
}

static void test_print_growth(const char *mode, kJSON_bool format)
{
	kJSON *root = secret_tree(0);
	const char *name = format ? "kJSON_Print" : "kJSON_PrintUnformatted";
	char *out;

	begin_print(0);
	out = format ? kJSON_Print(root) : kJSON_PrintUnformatted(root);
	end_print();

	is(out, format ? expected_formatted : expected_unformatted, "%s, %s: output unchanged (control)", mode, name);
	ok(out != NULL && strstr(out, SECRET) != NULL, "%s, %s: printed text holds the secret (control)", mode, name);
	ok(releases >= 2, "%s, %s: the work buffer grew, %d releases (control)", mode, name, releases);
	ok(nonzero_releases - last_release_nonzero == 0, "%s, %s: outgrown buffers wiped before release (%d not)",
	   mode, name, nonzero_releases - last_release_nonzero);
	ok(last_release_nonzero == 0, "%s, %s: work buffer wiped before release", mode, name);

	test_free(out);
	kJSON_Delete(root);
}

/* ensure() can't allocate the grown buffer: the second allocation call fails */
static void test_print_grow_failure(const char *mode)
{
	kJSON *root = secret_tree(0);
	char *out;

	begin_print(2);
	out = kJSON_PrintUnformatted(root);
	end_print();

	ok(out == NULL, "%s, growth allocation fails: print fails (control)", mode);
	ok(fired, "%s, growth allocation fails: injected failure fired (control)", mode);
	ok(releases >= 1, "%s, growth allocation fails: %d releases (control)", mode, releases);
	ok(nonzero_releases == 0, "%s, growth allocation fails: buffers wiped before release (%d not)",
	   mode, nonzero_releases);

	test_free(out);
	kJSON_Delete(root);
}

/* print() can't allocate the final copy: the third and last allocation call fails */
static void test_print_final_copy_failure(const char *mode)
{
	kJSON *root = secret_tree(0);
	char *out;

	begin_print(3);
	out = kJSON_PrintUnformatted(root);
	end_print();

	ok(out == NULL, "%s, final copy fails: print fails (control)", mode);
	ok(fired && alloc_calls == 3, "%s, final copy fails: injected failure fired on the last call, %d calls (control)", mode, alloc_calls);
	ok(releases >= 2, "%s, final copy fails: %d releases (control)", mode, releases);
	ok(nonzero_releases == 0, "%s, final copy fails: buffers wiped before release (%d not)", mode, nonzero_releases);

	test_free(out);
	kJSON_Delete(root);
}

/* print_value() fails on the invalid item after the secret was printed */
static void test_print_invalid_item(const char *mode)
{
	kJSON *root = secret_tree(1);
	char *out;

	begin_print(0);
	out = kJSON_PrintUnformatted(root);
	end_print();

	ok(out == NULL, "%s, invalid item: print fails (control)", mode);
	ok(releases >= 2, "%s, invalid item: %d releases (control)", mode, releases);
	ok(nonzero_releases == 0, "%s, invalid item: buffers wiped before release (%d not)", mode, nonzero_releases);

	test_free(out);
	kJSON_Delete(root);
}

static void test_print_buffered_invalid_item(const char *mode)
{
	kJSON *root = secret_tree(1);
	char *out;

	begin_print(0);
	out = kJSON_PrintBuffered(root, 128, false);
	end_print();

	ok(out == NULL, "%s, kJSON_PrintBuffered invalid item: print fails (control)", mode);
	ok(releases >= 2, "%s, kJSON_PrintBuffered invalid item: %d releases (control)", mode, releases);
	ok(nonzero_releases == 0, "%s, kJSON_PrintBuffered invalid item: buffers wiped before release (%d not)",
	   mode, nonzero_releases);

	test_free(out);
	kJSON_Delete(root);
}

/* ensure() fails and releases the buffer, so kJSON_PrintBuffered's failure path gets NULL */
static void test_print_buffered_grow_failure(const char *mode)
{
	kJSON *root = secret_tree(0);
	char *out;

	begin_print(2);
	out = kJSON_PrintBuffered(root, 128, false);
	end_print();

	ok(out == NULL, "%s, kJSON_PrintBuffered growth allocation fails: print fails (control)", mode);
	ok(fired, "%s, kJSON_PrintBuffered growth allocation fails: injected failure fired (control)", mode);
	ok(releases == 1, "%s, kJSON_PrintBuffered growth allocation fails: buffer released once, %d releases (control)",
	   mode, releases);
	ok(nonzero_releases == 0, "%s, kJSON_PrintBuffered growth allocation fails: buffer wiped before release", mode);

	test_free(out);
	kJSON_Delete(root);
}

/*
 * prebuffer 0: ensure() grows a 0-byte buffer. Run with the realloc model
 * installed: its controls pass on the unchanged code, whose realloc copies no
 * byte from the 0-byte block, and under ASAN it checks that the copy in
 * ensure() reads no byte past the 0-byte buffer.
 */
static void test_print_buffered_prebuffer_zero(const char *mode)
{
	kJSON *root = secret_tree(0);
	char *out;

	begin_print(0);
	out = kJSON_PrintBuffered(root, 0, false);
	end_print();

	is(out, expected_unformatted, "%s, kJSON_PrintBuffered prebuffer 0: output unchanged (control)", mode);
	ok(releases >= 2, "%s, kJSON_PrintBuffered prebuffer 0: %d releases (control)", mode, releases);
	ok(nonzero_releases == 0, "%s, kJSON_PrintBuffered prebuffer 0: outgrown buffers wiped before release (%d not)",
	   mode, nonzero_releases);

	test_free(out);
	kJSON_Delete(root);
}

static void run_cases(const char *mode)
{
	test_print_growth(mode, true);
	test_print_growth(mode, false);
	test_print_grow_failure(mode);
	test_print_final_copy_failure(mode);
	test_print_invalid_item(mode);
	test_print_buffered_invalid_item(mode);
	test_print_buffered_grow_failure(mode);
}

int main(int argc, char **argv)
{
	const char *realloc_mode = "default hooks (moving realloc model)";
	const char *custom_mode = "custom hooks";

	plan(59);

	memset(pad, 'a', PAD_LENGTH);
	pad[PAD_LENGTH] = '\0';
	snprintf(expected_unformatted, sizeof(expected_unformatted), "{\"url\":\"%s\",\"pad\":\"%s\"}", SECRET_URL, pad);
	snprintf(expected_formatted, sizeof(expected_formatted), "{\n\t\"url\":\t\"%s\",\n\t\"pad\":\t\"%s\"\n}",
			 SECRET_URL, pad);

	install_hooks(1);
	run_cases(realloc_mode);
	test_print_buffered_prebuffer_zero(realloc_mode);

	install_hooks(0);
	run_cases(custom_mode);

	kJSON_InitHooks(NULL);

	done_testing();
}
