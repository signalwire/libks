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
 * The bundled cJSON must wipe every heap block that holds printed JSON, a
 * key or value string of a tree, a number's text or an item before it
 * releases it, and the stack buffer print_number() prints a number into
 * before that function returns (libks local change).
 *
 * The test compiles cJSON.c itself to reach the static global_hooks and
 * install its own allocator. It defines what libks2 gets as private
 * definitions (CJSON_HIDE_SYMBOLS, CJSON_NESTING_LIMIT). libks2 keeps its
 * kJSON_* symbols hidden, so the copy compiled here does not clash with it.
 *
 * The test also compiles ks_json.c, so the ks_json_* functions it calls run
 * on that copy; KS_DECLARE_STATIC keeps KS_DECLARE from marking the copies
 * dllimport on Windows. The ks_json_* functions defined here take precedence
 * over libks2's. In a KS_STATIC build hiding does not keep the copies apart,
 * but an archive member is linked only for a symbol still undefined, and
 * every symbol of cJSON.c and ks_json.c is defined here.
 */

/* every system header cJSON.c includes comes first, so none is read with memset and sprintf redefined below */
#include <string.h>
#include <stdio.h>
#include <math.h>
#include <stdlib.h>
#include <limits.h>
#include <ctype.h>
#include <float.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

/* size of number_buffer in print_number() */
#define NUMBER_BUFFER_SIZE 26

/* Checks and failure injection are on only between arm() and disarm(), around the call under test. */
static int armed;
/* the last sprintf call of cJSON.c while armed: its buffer (0: no call yet), format and text length */
static uintptr_t sprintf_buffer;
static const char *sprintf_format;
static size_t sprintf_length;
static int sprintf_calls;
/* what sprintf returns to cJSON.c while armed instead of the text length (0: the text length) */
static int forced_sprintf_result;
/* the buffer of the last sprintf call was zeroed while it held that call's text */
static int sprintf_buffer_wiped;

/*
 * cJSON.c is compiled with its sprintf calls going to test_sprintf() and its
 * pointer to memset set to test_memset(). They see print_number()'s stack
 * buffer while the function still runs; after it returned the buffer can't be
 * read. A wipe counts only when it goes through that pointer: direct memset
 * calls, which the compiler may drop, go to plain_memset().
 */
static int test_sprintf(char *buffer, const char *format, ...)
{
	va_list args;
	int length;

	va_start(args, format);
	length = vsprintf(buffer, format, args);
	va_end(args);

	if (!armed) {
		return length;
	}

	sprintf_buffer = (uintptr_t)buffer;
	sprintf_format = format;
	sprintf_length = length > 0 ? (size_t)length : 0;
	sprintf_calls++;
	sprintf_buffer_wiped = 0;

	return forced_sprintf_result != 0 ? forced_sprintf_result : length;
}

/*
 * The buffer is matched by its address: the heap buffers cJSON.c wipes can
 * hold the same text.
 */
static void *test_memset(void *pointer, int value, size_t size)
{
	if (armed && sprintf_buffer != 0 && (uintptr_t)pointer == sprintf_buffer && value == 0 &&
		size >= NUMBER_BUFFER_SIZE && sprintf_length > 0 && strlen(pointer) == sprintf_length) {
		sprintf_buffer_wiped = 1;
	}

	return memset(pointer, value, size);
}

static void *plain_memset(void *pointer, int value, size_t size)
{
	return memset(pointer, value, size);
}

#define CJSON_HIDE_SYMBOLS 1
#define CJSON_NESTING_LIMIT 64
/*
 * memset without parentheses, in the initialiser of cJSON.c's pointer, becomes
 * test_memset; a direct call memset(...) becomes plain_memset(...)
 */
#undef memset
#define memset test_memset
#define test_memset(pointer, value, size) plain_memset(pointer, value, size)
#undef sprintf
#define sprintf test_sprintf
#include "../src/include/cJSON/cJSON.c"
#undef memset
#undef test_memset
#undef sprintf
#define KS_DECLARE_STATIC 1
#include "../src/ks_json.c"

#include "tap.h"

#define SECRET "user:s3cret-Pa55"
#define SECRET_URL "https://" SECRET "@example.com/hook"
#define SECRET_KEY "api-key-s3cret"
#define SECRET_NUMBER "4111111111111111"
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
	/* a byte the code never writes is not zero by chance */
	memset(header + 1, 0xA5, size);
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

static void arm(int fail_at_call)
{
	fail_at = fail_at_call;
	alloc_calls = 0;
	fired = 0;
	releases = 0;
	nonzero_releases = 0;
	last_release_nonzero = 0;
	sprintf_buffer = 0;
	sprintf_format = NULL;
	sprintf_length = 0;
	sprintf_calls = 0;
	sprintf_buffer_wiped = 0;
	armed = 1;
}

static void disarm(void)
{
	armed = 0;
	forced_sprintf_result = 0;
}

/* no byte other than zero after the first NUL of a string, up to the end of its test block */
static int tail_is_zero(const char *string)
{
	const block_header *header = (const block_header *)string - 1;
	size_t length = strlen(string) + 1;

	return length <= header->size && block_is_zero((const unsigned char *)string + length, header->size - length);
}

/* tail_is_zero() for every key and value string of a tree */
static int tree_tails_zero(const kJSON *item)
{
	for (; item != NULL; item = item->next) {
		if (item->string != NULL && !tail_is_zero(item->string)) {
			return 0;
		}
		if (item->valuestring != NULL && !tail_is_zero(item->valuestring)) {
			return 0;
		}
		if (!tree_tails_zero(item->child)) {
			return 0;
		}
	}

	return 1;
}

/* a string item that owns its key, as an item detached from an object does */
static kJSON *keyed_string(const char *key, const char *value)
{
	kJSON *item = kJSON_CreateString(value);

	if (item == NULL) {
		BAIL_OUT("kJSON_CreateString failed");
	}

	item->string = (char *)kJSON_strdup((const unsigned char *)key, &global_hooks);
	if (item->string == NULL) {
		BAIL_OUT("kJSON_strdup failed");
	}

	return item;
}

static kJSON *parse_or_bail(const char *json)
{
	kJSON *item = kJSON_Parse(json);

	if (item == NULL) {
		BAIL_OUT("kJSON_Parse failed");
	}

	return item;
}

/* {"name":"old"}, *old set to its member */
static kJSON *object_with_member(kJSON **old)
{
	kJSON *object = kJSON_CreateObject();

	if (object == NULL || kJSON_AddStringToObject(object, "name", "old") == NULL) {
		BAIL_OUT("creating {\"name\":\"old\"} failed");
	}

	*old = object->child;
	return object;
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

	arm(0);
	out = format ? kJSON_Print(root) : kJSON_PrintUnformatted(root);
	disarm();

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

	arm(2);
	out = kJSON_PrintUnformatted(root);
	disarm();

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

	arm(3);
	out = kJSON_PrintUnformatted(root);
	disarm();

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

	arm(0);
	out = kJSON_PrintUnformatted(root);
	disarm();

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

	arm(0);
	out = kJSON_PrintBuffered(root, 128, false);
	disarm();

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

	arm(2);
	out = kJSON_PrintBuffered(root, 128, false);
	disarm();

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

	arm(0);
	out = kJSON_PrintBuffered(root, 0, false);
	disarm();

	is(out, expected_unformatted, "%s, kJSON_PrintBuffered prebuffer 0: output unchanged (control)", mode);
	ok(releases >= 2, "%s, kJSON_PrintBuffered prebuffer 0: %d releases (control)", mode, releases);
	ok(nonzero_releases == 0, "%s, kJSON_PrintBuffered prebuffer 0: outgrown buffers wiped before release (%d not)",
	   mode, nonzero_releases);

	test_free(out);
	kJSON_Delete(root);
}

typedef struct number_case {
	const char *json;
	const char *printed;
	/* the format of the last sprintf call and the number of calls show which branch printed the number */
	const char *format;
	int calls;
} number_case;

/* one number for each format print_number() uses */
static const number_case number_cases[] = {
	{ "1e999", "null", "null", 1 },
	{ "2147483647", "2147483647", "%d", 1 },
	{ SECRET_NUMBER ".5", SECRET_NUMBER ".500000", "%lf", 1 },
	{ SECRET_NUMBER, SECRET_NUMBER, "%lld", 1 },
	{ "12345678901234500000", "1.23456789012345e+19", "%1.15g", 1 },
	{ "18446744073709551616", "1.8446744073709552e+19", "%1.17g", 2 },
};

static void test_print_number(const char *mode, const number_case *number)
{
	kJSON *item = parse_or_bail(number->json);
	char out[64] = "";
	kJSON_bool printed;

	arm(0);
	printed = kJSON_PrintPreallocated(item, out, sizeof(out), false);
	disarm();

	is(printed ? out : NULL, number->printed, "%s, print number %s: output unchanged (control)", mode, number->json);
	is(sprintf_format, number->format, "%s, print number %s: last format (control)", mode, number->json);
	ok(sprintf_calls == number->calls, "%s, print number %s: %d sprintf calls (control)", mode, number->json,
	   sprintf_calls);
	ok(sprintf_buffer_wiped, "%s, print number %s: stack buffer wiped before return", mode, number->json);

	kJSON_Delete(item);
}

/* the caller's buffer is too small for the number, and ensure() can't grow it */
static void test_print_number_preallocated_too_small(const char *mode)
{
	kJSON *item = parse_or_bail(SECRET_NUMBER);
	char out[8] = "";
	kJSON_bool printed;

	arm(0);
	printed = kJSON_PrintPreallocated(item, out, sizeof(out), false);
	disarm();

	ok(!printed, "%s, print number, preallocated buffer too small: print fails (control)", mode);
	ok(sprintf_buffer_wiped, "%s, print number, preallocated buffer too small: stack buffer wiped before return",
	   mode);

	kJSON_Delete(item);
}

/* ensure() can't allocate the grown buffer for the number: the second allocation call fails */
static void test_print_number_grow_failure(const char *mode)
{
	kJSON *item = parse_or_bail(SECRET_NUMBER);
	char *out;

	arm(2);
	out = kJSON_PrintBuffered(item, 8, false);
	disarm();

	ok(out == NULL, "%s, print number, growth allocation fails: print fails (control)", mode);
	ok(fired, "%s, print number, growth allocation fails: injected failure fired (control)", mode);
	ok(sprintf_buffer_wiped, "%s, print number, growth allocation fails: stack buffer wiped before return", mode);

	test_free(out);
	kJSON_Delete(item);
}

/* sprintf reports an error or a text that does not fit; the text it wrote does fit */
static void test_print_number_bad_length(const char *mode, int result)
{
	kJSON *item = parse_or_bail(SECRET_NUMBER);
	char out[64] = "";
	kJSON_bool printed;

	forced_sprintf_result = result;
	arm(0);
	printed = kJSON_PrintPreallocated(item, out, sizeof(out), false);
	disarm();

	ok(!printed, "%s, print number, sprintf returns %d: print fails (control)", mode, result);
	ok(sprintf_buffer_wiped, "%s, print number, sprintf returns %d: stack buffer wiped before return", mode, result);

	kJSON_Delete(item);
}

/*
 * Nested objects and arrays with a secret key, secret values and a number.
 * A parsed string's block is at least one byte larger than the string (its
 * size counts the opening quote); \u escapes in a key and a value make
 * theirs larger still.
 */
static const char parsed_tree_json[] = "{\"" SECRET_KEY "\":\"" SECRET "\",\"nested\":{\"list\":[\"" SECRET "\","
	SECRET_NUMBER ",{\"k\\u00e9y\":\"" SECRET "\\u00e9\\ud83d\\ude00\"}]}}";

static void test_delete_parsed_tree(const char *mode)
{
	kJSON *root = parse_or_bail(parsed_tree_json);

	ok(tree_tails_zero(root), "%s, parsed tree: no string block holds a byte after the string's NUL", mode);

	arm(0);
	kJSON_Delete(root);
	disarm();

	/* 8 items, 4 keys and 3 values */
	ok(releases == 15, "%s, kJSON_Delete parsed tree: %d releases (control)", mode, releases);
	ok(nonzero_releases == 0, "%s, kJSON_Delete parsed tree: keys, values and items wiped before release (%d not)",
	   mode, nonzero_releases);
}

static void test_delete_number_item(const char *mode)
{
	kJSON *number = kJSON_CreateNumber(4111111111111111.0);

	if (number == NULL) {
		BAIL_OUT("kJSON_CreateNumber failed");
	}

	arm(0);
	kJSON_Delete(number);
	disarm();

	ok(releases == 1, "%s, kJSON_Delete number: %d releases (control)", mode, releases);
	ok(nonzero_releases == 0, "%s, kJSON_Delete number: item with its number value wiped before release", mode);
}

/* a reference value and a constant key are not the tree's: they are left as they are and not released */
static void test_delete_reference_and_const_key(const char *mode)
{
	/* writable, so a write shows in the comparison instead of crashing */
	static char reference_value[] = SECRET;
	static char const_key[] = SECRET_KEY;
	kJSON *object = kJSON_CreateObject();
	kJSON *reference = kJSON_CreateStringReference(reference_value);

	if (object == NULL || reference == NULL || !kJSON_AddItemToObjectCS(object, const_key, reference)) {
		BAIL_OUT("creating the reference member failed");
	}

	arm(0);
	kJSON_Delete(object);
	disarm();

	ok(releases == 2, "%s, kJSON_Delete reference and constant key: only the 2 items released, %d releases (control)",
	   mode, releases);
	ok(strcmp(reference_value, SECRET) == 0 && strcmp(const_key, SECRET_KEY) == 0,
	   "%s, kJSON_Delete reference and constant key: both left intact (control)", mode);
	ok(nonzero_releases == 0, "%s, kJSON_Delete reference and constant key: items wiped before release (%d not)",
	   mode, nonzero_releases);
}

/* \u0000 ends the parsed string early: the rest of the secret follows the NUL in the block */
static void test_parse_embedded_nul(const char *mode)
{
	kJSON *item = parse_or_bail("\"a\\u0000" SECRET "\"");

	ok(item->valuestring != NULL && strcmp(item->valuestring, "a") == 0,
	   "%s, \\u0000 in a string: value is \"a\" (control)", mode);
	ok(item->valuestring != NULL && tail_is_zero(item->valuestring), "%s, \\u0000 in a string: no byte after the NUL",
	   mode);

	arm(0);
	kJSON_Delete(item);
	disarm();

	ok(releases == 2, "%s, \\u0000 in a string, kJSON_Delete: %d releases (control)", mode, releases);
	ok(nonzero_releases == 0, "%s, \\u0000 in a string, kJSON_Delete: value and item wiped before release (%d not)",
	   mode, nonzero_releases);
}

/* parse_string() fails on the invalid escape after it unescaped the secret */
static void test_parse_string_failure(const char *mode)
{
	kJSON *item;

	arm(0);
	item = kJSON_Parse("\"" SECRET "\\x\"");
	disarm();

	ok(item == NULL, "%s, invalid escape after a secret: parse fails (control)", mode);
	/* the partly unescaped string and the root item */
	ok(releases == 2, "%s, invalid escape after a secret: %d releases (control)", mode, releases);
	ok(nonzero_releases == 0, "%s, invalid escape after a secret: string wiped before release (%d not)",
	   mode, nonzero_releases);

	kJSON_Delete(item);
}

/* the object fails after a complete secret member: the partial tree is deleted */
static void test_parse_object_failure(const char *mode)
{
	kJSON *item;

	arm(0);
	item = kJSON_Parse("{\"" SECRET_KEY "\":\"" SECRET "\",\"next\":}");
	disarm();

	ok(item == NULL, "%s, object fails after a secret member: parse fails (control)", mode);
	/* the root, 2 members, their 2 keys and the secret value */
	ok(releases == 6, "%s, object fails after a secret member: %d releases (control)", mode, releases);
	ok(nonzero_releases == 0, "%s, object fails after a secret member: partial tree wiped before release (%d not)",
	   mode, nonzero_releases);

	kJSON_Delete(item);
}

/* parse_number() copies the number's text into a temporary block, on success and on a parse error */
static void test_parse_number(const char *mode, const char *json, int valid)
{
	kJSON *item;

	arm(0);
	item = kJSON_Parse(json);
	disarm();

	if (valid) {
		ok(item != NULL && item->valuedouble == 4111111111111111.0, "%s, number %s: parsed (control)", mode, json);
		ok(releases == 1, "%s, number %s: the text released, %d releases (control)", mode, json, releases);
	} else {
		ok(item == NULL, "%s, number %s: parse fails (control)", mode, json);
		ok(releases == 2, "%s, number %s: the text and the root item released, %d releases (control)",
		   mode, json, releases);
	}
	ok(nonzero_releases == 0, "%s, number %s: text wiped before release (%d not)", mode, json, nonzero_releases);

	kJSON_Delete(item);
}

static void test_set_valuestring_longer(const char *mode)
{
	kJSON *item = kJSON_CreateString(SECRET);
	char *value;

	if (item == NULL) {
		BAIL_OUT("kJSON_CreateString failed");
	}

	arm(0);
	value = kJSON_SetValuestring(item, SECRET "-and-a-longer-one");
	disarm();

	ok(value != NULL && strcmp(item->valuestring, SECRET "-and-a-longer-one") == 0,
	   "%s, kJSON_SetValuestring longer: value set (control)", mode);
	ok(releases == 1, "%s, kJSON_SetValuestring longer: %d releases (control)", mode, releases);
	ok(nonzero_releases == 0, "%s, kJSON_SetValuestring longer: old value wiped before release", mode);

	kJSON_Delete(item);
}

/* a shorter value is copied over the old one in place */
static void test_set_valuestring_shorter(const char *mode)
{
	kJSON *item = kJSON_CreateString(SECRET);
	char *value;

	if (item == NULL) {
		BAIL_OUT("kJSON_CreateString failed");
	}

	value = kJSON_SetValuestring(item, "x");

	ok(value != NULL && strcmp(item->valuestring, "x") == 0, "%s, kJSON_SetValuestring shorter: value set (control)",
	   mode);
	ok(tail_is_zero(item->valuestring), "%s, kJSON_SetValuestring shorter: no byte of the old value after the NUL",
	   mode);

	arm(0);
	kJSON_Delete(item);
	disarm();

	ok(releases == 2, "%s, kJSON_SetValuestring shorter, kJSON_Delete: %d releases (control)", mode, releases);
	ok(nonzero_releases == 0,
	   "%s, kJSON_SetValuestring shorter, kJSON_Delete: value and item wiped before release (%d not)",
	   mode, nonzero_releases);
}

static void test_add_item_previous_key(const char *mode)
{
	kJSON *object = kJSON_CreateObject();
	kJSON *item = keyed_string(SECRET_KEY, "value");
	kJSON_bool added;

	if (object == NULL) {
		BAIL_OUT("kJSON_CreateObject failed");
	}

	arm(0);
	added = kJSON_AddItemToObject(object, "name", item);
	disarm();

	ok(added && strcmp(item->string, "name") == 0, "%s, kJSON_AddItemToObject keyed item: new key set (control)", mode);
	ok(releases == 1, "%s, kJSON_AddItemToObject keyed item: %d releases (control)", mode, releases);
	ok(nonzero_releases == 0, "%s, kJSON_AddItemToObject keyed item: previous key wiped before release", mode);

	if (!added) {
		kJSON_Delete(item);
	}
	kJSON_Delete(object);
}

static void test_replace_item_in_object_previous_key(const char *mode)
{
	kJSON *old;
	kJSON *object = object_with_member(&old);
	kJSON *replacement = keyed_string(SECRET_KEY, "new");
	kJSON_bool replaced;

	arm(0);
	replaced = kJSON_ReplaceItemInObject(object, "name", replacement);
	disarm();

	ok(replaced && object->child == replacement && strcmp(replacement->string, "name") == 0,
	   "%s, kJSON_ReplaceItemInObject: replacement in place with the key (control)", mode);
	/* the replacement's previous key, the replaced item, its key and value */
	ok(releases == 4, "%s, kJSON_ReplaceItemInObject: %d releases (control)", mode, releases);
	ok(nonzero_releases == 0,
	   "%s, kJSON_ReplaceItemInObject: previous key and replaced item wiped before release (%d not)",
	   mode, nonzero_releases);

	if (!replaced) {
		kJSON_Delete(replacement);
	}
	kJSON_Delete(object);
}

/* the last allocation of kJSON_Duplicate fails: the copy so far, secrets included, is deleted */
static void test_duplicate_failure(const char *mode)
{
	kJSON *tree = parse_or_bail("{\"" SECRET_KEY "\":\"" SECRET "\",\"nested\":{\"" SECRET_KEY "\":\"" SECRET "\"}}");
	kJSON *copy;
	int calls;

	arm(0);
	copy = kJSON_Duplicate(tree, true);
	disarm();
	calls = alloc_calls;
	ok(copy != NULL && calls > 1, "%s, kJSON_Duplicate: copies with %d allocations (control)", mode, calls);
	kJSON_Delete(copy);

	arm(calls);
	copy = kJSON_Duplicate(tree, true);
	disarm();

	ok(copy == NULL && fired, "%s, kJSON_Duplicate last allocation fails: copy fails (control)", mode);
	ok(releases == calls - 1, "%s, kJSON_Duplicate last allocation fails: %d releases of %d blocks (control)",
	   mode, releases, calls - 1);
	ok(nonzero_releases == 0, "%s, kJSON_Duplicate last allocation fails: partial copy wiped before release (%d not)",
	   mode, nonzero_releases);

	kJSON_Delete(copy);
	kJSON_Delete(tree);
}

/* ks_json_replace_item: the replacement takes over the key, its own key goes with the replaced item */
static void test_replace_item(const char *mode)
{
	kJSON *old;
	kJSON *parent = object_with_member(&old);
	kJSON *replacement = keyed_string(SECRET_KEY, "new");
	kJSON *item = old;
	ks_bool_t replaced;

	arm(0);
	replaced = ks_json_replace_item(parent, &item, replacement);
	disarm();

	ok(replaced == KS_TRUE && item == NULL && parent->child == replacement,
	   "%s, ks_json_replace_item: replacement in place (control)", mode);
	ok(replacement->string != NULL && strcmp(replacement->string, "name") == 0 &&
	   !(replacement->type & kJSON_StringIsConst),
	   "%s, ks_json_replace_item: replacement carries the replaced item's key (control)", mode);
	ok(alloc_calls == 0, "%s, ks_json_replace_item: no allocation (%d)", mode, alloc_calls);
	/* the replaced item, its value and the replacement's previous key */
	ok(releases == 3, "%s, ks_json_replace_item: %d releases", mode, releases);
	ok(nonzero_releases == 0, "%s, ks_json_replace_item: previous key and replaced item wiped before release (%d not)",
	   mode, nonzero_releases);

	if (replaced != KS_TRUE) {
		kJSON_Delete(replacement);
	}
	kJSON_Delete(parent);
}

/* {const_key:"old"}, with the key added as a constant (not owned by the tree); *old set to its member */
static kJSON *object_with_const_member(char *const_key, kJSON **old)
{
	kJSON *object = kJSON_CreateObject();
	kJSON *member = kJSON_CreateString("old");

	if (object == NULL || member == NULL || !kJSON_AddItemToObjectCS(object, const_key, member)) {
		BAIL_OUT("creating the constant key member failed");
	}

	*old = member;
	return object;
}

/* the replaced item's key is constant: the replacement gets its own copy of the key, without the flag */
static void test_replace_item_const_key(const char *mode)
{
	/* writable, so a write shows in the comparison instead of crashing */
	static char const_name[] = "name";
	kJSON *old;
	kJSON *parent = object_with_const_member(const_name, &old);
	kJSON *replacement = keyed_string(SECRET_KEY, "new");
	kJSON *item = old;
	ks_bool_t replaced;

	arm(0);
	replaced = ks_json_replace_item(parent, &item, replacement);
	disarm();

	ok(replaced == KS_TRUE && parent->child == replacement,
	   "%s, ks_json_replace_item constant key: replacement in place (control)", mode);
	ok(replacement->string != const_name && replacement->string != NULL && strcmp(replacement->string, "name") == 0 &&
	   !(replacement->type & kJSON_StringIsConst),
	   "%s, ks_json_replace_item constant key: replacement owns a copy of the key, without the flag (control)", mode);
	ok(ks_json_type_is_string(replacement), "%s, ks_json_replace_item constant key: replacement is a string (control)",
	   mode);
	ok(alloc_calls == 1, "%s, ks_json_replace_item constant key: the key copied, %d allocations (control)",
	   mode, alloc_calls);
	/* the replaced item, its value and the replacement's previous key */
	ok(releases == 3, "%s, ks_json_replace_item constant key: %d releases (control)", mode, releases);
	ok(nonzero_releases == 0,
	   "%s, ks_json_replace_item constant key: previous key and replaced item wiped before release (%d not)",
	   mode, nonzero_releases);

	arm(0);
	kJSON_Delete(parent);
	disarm();

	ok(strcmp(const_name, "name") == 0,
	   "%s, ks_json_replace_item constant key, kJSON_Delete: constant key left intact (control)", mode);
	/* the parent, the replacement, its value and its key copy */
	ok(releases == 4, "%s, ks_json_replace_item constant key, kJSON_Delete: key copy released, %d releases (control)",
	   mode, releases);
	ok(nonzero_releases == 0,
	   "%s, ks_json_replace_item constant key, kJSON_Delete: all wiped before release (%d not)",
	   mode, nonzero_releases);

	if (replaced != KS_TRUE) {
		kJSON_Delete(replacement);
	}
}

/* the copy of a constant key can't be allocated: nothing changes */
static void test_replace_item_const_key_copy_fails(const char *mode)
{
	static char const_name[] = "name";
	kJSON *old;
	kJSON *parent = object_with_const_member(const_name, &old);
	kJSON *replacement = keyed_string(SECRET_KEY, "new");
	kJSON *item = old;
	char *replacement_key = replacement->string;
	int old_type = old->type;
	int replacement_type = replacement->type;
	ks_bool_t replaced;

	arm(1);
	replaced = ks_json_replace_item(parent, &item, replacement);
	disarm();

	ok(replaced == KS_FALSE && fired && item == old && parent->child == old,
	   "%s, ks_json_replace_item constant key, copy fails: fails (control)", mode);
	/* old is read only if the call failed: a replace that succeeded deleted it */
	ok(replaced == KS_FALSE && old->string == const_name && old->type == old_type &&
	   replacement->string == replacement_key && replacement->type == replacement_type,
	   "%s, ks_json_replace_item constant key, copy fails: keys and flags unchanged (control)", mode);
	ok(releases == 0, "%s, ks_json_replace_item constant key, copy fails: nothing released, %d releases (control)",
	   mode, releases);

	if (replaced != KS_TRUE) {
		kJSON_Delete(replacement);
	}
	kJSON_Delete(parent);
}

/* the replace fails after the key was copied (no parent, or a parent without children): the swap is undone */
static void test_replace_item_const_key_failure(const char *mode, int null_parent)
{
	static char const_name[] = "name";
	kJSON *old;
	kJSON *parent = object_with_const_member(const_name, &old);
	kJSON *empty = kJSON_CreateObject();
	kJSON *replacement = keyed_string(SECRET_KEY, "new");
	kJSON *item = old;
	char *replacement_key = replacement->string;
	int old_type = old->type;
	int replacement_type = replacement->type;
	const char *name = null_parent ? "NULL parent" : "empty parent";
	ks_bool_t replaced;

	if (empty == NULL) {
		BAIL_OUT("kJSON_CreateObject failed");
	}

	arm(0);
	replaced = ks_json_replace_item(null_parent ? NULL : empty, &item, replacement);
	disarm();

	ok(replaced == KS_FALSE && item == old && parent->child == old,
	   "%s, ks_json_replace_item constant key, %s: fails (control)", mode, name);
	ok(old->string == const_name && old->type == old_type && replacement->string == replacement_key &&
	   replacement->type == replacement_type,
	   "%s, ks_json_replace_item constant key, %s: keys and flags unchanged (control)", mode, name);
	ok(alloc_calls == 1 && releases == 1,
	   "%s, ks_json_replace_item constant key, %s: the key copy allocated and released (%d, %d) (control)",
	   mode, name, alloc_calls, releases);
	ok(nonzero_releases == 1,
	   "%s, ks_json_replace_item constant key, %s: the copy of the live constant key released, %d not wiped (control)",
	   mode, name, nonzero_releases);

	kJSON_Delete(replacement);
	kJSON_Delete(empty);
	kJSON_Delete(parent);
}

/* the replacement's key is constant: it goes with the replaced item, which leaves it as it is */
static void test_replace_item_const_replacement_key(const char *mode, int null_parent)
{
	/* writable, so a write shows in the comparison instead of crashing */
	static char const_key[] = SECRET_KEY;
	kJSON *old;
	kJSON *parent = object_with_member(&old);
	kJSON *replacement = kJSON_CreateString("new");
	kJSON *item = old;
	char *old_key = old->string;
	int old_type = old->type;
	int replacement_type;
	const char *name = null_parent ? "NULL parent" : "success";
	ks_bool_t replaced;

	if (replacement == NULL) {
		BAIL_OUT("kJSON_CreateString failed");
	}
	/* as kJSON_AddItemToObjectCS() leaves an item */
	replacement->string = const_key;
	replacement->type |= kJSON_StringIsConst;
	replacement_type = replacement->type;

	arm(0);
	replaced = ks_json_replace_item(null_parent ? NULL : parent, &item, replacement);
	disarm();

	if (null_parent) {
		ok(replaced == KS_FALSE && item == old && parent->child == old,
		   "%s, ks_json_replace_item constant replacement key, %s: fails (control)", mode, name);
		ok(old->string == old_key && old->type == old_type && replacement->string == const_key &&
		   replacement->type == replacement_type,
		   "%s, ks_json_replace_item constant replacement key, %s: keys and flags unchanged (control)", mode, name);
		ok(alloc_calls == 0 && releases == 0,
		   "%s, ks_json_replace_item constant replacement key, %s: nothing allocated or released (%d, %d)",
		   mode, name, alloc_calls, releases);
	} else {
		ok(replaced == KS_TRUE && item == NULL && parent->child == replacement,
		   "%s, ks_json_replace_item constant replacement key: replacement in place (control)", mode);
		ok(replacement->string == old_key && !(replacement->type & kJSON_StringIsConst),
		   "%s, ks_json_replace_item constant replacement key: replacement takes the owned key", mode);
		ok(alloc_calls == 0, "%s, ks_json_replace_item constant replacement key: %d allocations",
		   mode, alloc_calls);
		/* the replaced item and its value; the constant key is not released */
		ok(releases == 2 && nonzero_releases == 0,
		   "%s, ks_json_replace_item constant replacement key: %d releases, %d not wiped",
		   mode, releases, nonzero_releases);
	}
	ok(strcmp(const_key, SECRET_KEY) == 0,
	   "%s, ks_json_replace_item constant replacement key, %s: constant key left intact (control)", mode, name);

	if (replaced != KS_TRUE) {
		kJSON_Delete(replacement);
	}
	kJSON_Delete(parent);
}

/* kJSON_ReplaceItemViaPointer fails (no parent) or is not called (no replacement): keys and flags stay */
static void test_replace_item_failure(const char *mode, int null_parent)
{
	kJSON *old;
	kJSON *parent = object_with_member(&old);
	kJSON *replacement = keyed_string(SECRET_KEY, "new");
	kJSON *item = old;
	char *old_key = old->string;
	char *replacement_key = replacement->string;
	int old_type = old->type;
	int replacement_type = replacement->type;
	const char *name = null_parent ? "NULL parent" : "NULL replacement";
	ks_bool_t replaced;

	arm(0);
	replaced = ks_json_replace_item(null_parent ? NULL : parent, &item, null_parent ? replacement : NULL);
	disarm();

	ok(replaced == KS_FALSE && item == old && parent->child == old, "%s, ks_json_replace_item %s: fails (control)",
	   mode, name);
	ok(old->string == old_key && old->type == old_type && replacement->string == replacement_key &&
	   replacement->type == replacement_type, "%s, ks_json_replace_item %s: keys and flags unchanged (control)",
	   mode, name);
	ok(alloc_calls == 0 && releases == 0, "%s, ks_json_replace_item %s: nothing allocated or released (%d, %d)",
	   mode, name, alloc_calls, releases);

	kJSON_Delete(replacement);
	kJSON_Delete(parent);
}

/* array children have no key: the replacement keeps its own */
static void test_replace_item_array_child(const char *mode)
{
	kJSON *parent = kJSON_CreateArray();
	kJSON *old = kJSON_CreateString("old");
	kJSON *replacement = keyed_string(SECRET_KEY, "new");
	kJSON *item = old;
	char *replacement_key = replacement->string;
	ks_bool_t replaced;

	if (parent == NULL || old == NULL || !kJSON_AddItemToArray(parent, old)) {
		BAIL_OUT("creating [\"old\"] failed");
	}

	arm(0);
	replaced = ks_json_replace_item(parent, &item, replacement);
	disarm();

	ok(replaced == KS_TRUE && item == NULL && parent->child == replacement,
	   "%s, ks_json_replace_item array child: replacement in place (control)", mode);
	ok(replacement->string != NULL && replacement->string == replacement_key &&
	   strcmp(replacement->string, SECRET_KEY) == 0,
	   "%s, ks_json_replace_item array child: replacement keeps its key (control)", mode);
	ok(releases == 2, "%s, ks_json_replace_item array child: %d releases (control)", mode, releases);
	ok(nonzero_releases == 0, "%s, ks_json_replace_item array child: replaced item wiped before release (%d not)",
	   mode, nonzero_releases);

	if (replaced != KS_TRUE) {
		kJSON_Delete(replacement);
	}
	kJSON_Delete(parent);
}

/* replacing an item with itself changes nothing */
static void test_replace_item_self(const char *mode)
{
	kJSON *old;
	kJSON *parent = object_with_member(&old);
	kJSON *item = old;
	ks_bool_t replaced;

	arm(0);
	replaced = ks_json_replace_item(parent, &item, old);
	disarm();

	ok(replaced == KS_TRUE && item == NULL && parent->child == old && strcmp(old->string, "name") == 0,
	   "%s, ks_json_replace_item with itself: item and key unchanged (control)", mode);
	ok(alloc_calls == 0 && releases == 0,
	   "%s, ks_json_replace_item with itself: nothing allocated or released (control)", mode);

	kJSON_Delete(parent);
}

/* No tree function calls the reallocate hook, so these run with the custom hooks only. */
static void run_tree_cases(const char *mode)
{
	test_delete_parsed_tree(mode);
	test_delete_number_item(mode);
	test_delete_reference_and_const_key(mode);
	test_parse_embedded_nul(mode);
	test_parse_string_failure(mode);
	test_parse_object_failure(mode);
	test_parse_number(mode, "-", 0);
	test_parse_number(mode, "--" SECRET_NUMBER, 0);
	test_parse_number(mode, SECRET_NUMBER, 1);
	test_set_valuestring_longer(mode);
	test_set_valuestring_shorter(mode);
	test_add_item_previous_key(mode);
	test_replace_item_in_object_previous_key(mode);
	test_duplicate_failure(mode);
	test_replace_item(mode);
	test_replace_item_const_key(mode);
	test_replace_item_const_key_copy_fails(mode);
	test_replace_item_const_key_failure(mode, 1);
	test_replace_item_const_key_failure(mode, 0);
	test_replace_item_const_replacement_key(mode, 0);
	test_replace_item_const_replacement_key(mode, 1);
	test_replace_item_failure(mode, 1);
	test_replace_item_failure(mode, 0);
	test_replace_item_array_child(mode);
	test_replace_item_self(mode);
}

/* print_number() does not depend on the reallocate hook, so these run with the custom hooks only. */
static void run_number_cases(const char *mode)
{
	size_t i;

	for (i = 0; i < sizeof(number_cases) / sizeof(number_cases[0]); i++) {
		test_print_number(mode, &number_cases[i]);
	}
	test_print_number_preallocated_too_small(mode);
	test_print_number_grow_failure(mode);
	test_print_number_bad_length(mode, -1);
	/* one more than the text length the buffer holds with its NUL */
	test_print_number_bad_length(mode, NUMBER_BUFFER_SIZE);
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

	plan(182);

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
	run_tree_cases(custom_mode);
	run_number_cases(custom_mode);

	kJSON_InitHooks(NULL);

	done_testing();
}
