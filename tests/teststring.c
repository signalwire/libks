/*
 * Copyright (c) 2018-2023 SignalWire, Inc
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
#include "libks/ks.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "tap.h"

struct human_test_entry_s {
	ks_size_t size;
	int max_precision;
	const char *value;
};

static void test_human_size()
{
	static const struct human_test_entry_s entries[] = {
		{ 1024ull, 1, "1.0kB" },
		{ 1024ull * 1024, 1, "1.0MB" },
		{ 1024ull * 1024 * 1024, 1, "1.0GB" },
		{ 1024ull * 1024 * 1024 * 1024, 1, "1.0TB" },
		{ 1024ull * 1024 * 1024 * 1024 * 1024, 1, "1.0PB" },
		{ 1024ull * 1024 * 1024 * 1024 * 1024 * 1024, 1, "1.0EB" },
//		{ 1024ull * 1024 * 1024 * 1024 * 1024 * 1024 * 1024, 1, "1.0ZB" },
//		{ 1024ull * 1024 * 1024 * 1024 * 1024 * 1024 * 1024 * 1024, 1, "1.0YB" },

		{ 1024ull, 0, "1kB" },
		{ 1024ull * 1024, 0, "1MB" },
		{ 1024ull * 1024 * 1024, 0, "1GB" },
		{ 1024ull * 1024 * 1024 * 1024, 0, "1TB" },
		{ 1024ull * 1024 * 1024 * 1024 * 1024, 0, "1PB" },
//		{ 1024ull * 1024 * 1024 * 1024 * 1024 * 1024, 0, "1EB" },
//		{ 1024ull * 1024 * 1024 * 1024 * 1024 * 1024 * 1024, 0, "1ZB" },
//		{ 1024ull * 1024 * 1024 * 1024 * 1024 * 1024 * 1024 * 1024, 0, "1YB" },

		{0}
	};

	for (int32_t index = 0; entries[index].size != 0; index++) {

		char workspace[1024];

		ks_human_readable_size(entries[index].size,
			   	entries[index].max_precision, sizeof(workspace), workspace);

		printf("Checking if: %s == %s\n", workspace, entries[index].value);
		ok(!strcmp(workspace, entries[index].value));
	}
}

/* A backslash as the last character is a literal: the split ends at the terminator and leaves what follows it alone */
static int check_trailing_escape(const char *text, size_t text_size, char delim, const char *first, const char *second)
{
	char buf[64];
	char *argv[8] = { 0 };
	size_t end = strlen(text);
	unsigned int argc;
	int passed = 1;

	memcpy(buf, text, text_size);

	argc = ks_separate_string(buf, delim, argv, 8);

	printf("Checking the split of \"%s\" at '%c'\n", text, delim);
	passed &= ok(argc == 2);
	passed &= ok(argv[0] && !strcmp(argv[0], first));
	passed &= ok(argv[1] && !strcmp(argv[1], second));
	passed &= ok(!memcmp(buf + end, text + end, text_size - end));

	return passed;
}

static int test_separate_string_trailing_escape()
{
	static const char colons[] = "one:two\\\0three:four";
	static const char spaces[] = "one two\\\0three four";
	int passed = 1;

	passed &= check_trailing_escape(colons, sizeof(colons), ':', "one", "two\\");
	passed &= check_trailing_escape(spaces, sizeof(spaces), ' ', "one", "two\\");

	return passed;
}

static int check_u8_unescape(char *src, const char *expected)
{
	char buf[16];
	int passed = 1;
	int len = ks_u8_unescape(buf, (int)sizeof(buf), src);

	printf("Checking the unescape of \"%s\"\n", src);
	passed &= ok(len == (int)strlen(expected));
	passed &= ok(!strcmp(buf, expected));

	return passed;
}

/* The sources carry more text after their terminator, so reading past it shows in the output */
static int test_u8_unescape_trailing_escape()
{
	char one[] = "a\\\0b";
	char lone[] = "\\\0b";
	char escaped[] = "a\\\\\0b";
	char odd[] = "a\\\\\\\0b";
	char unicode[] = "\\u220e\0b";
	int passed = 1;

	passed &= check_u8_unescape(one, "a\\");
	passed &= check_u8_unescape(lone, "\\");
	passed &= check_u8_unescape(escaped, "a\\");
	passed &= check_u8_unescape(odd, "a\\\\");
	passed &= check_u8_unescape(unicode, "\xe2\x88\x8e");

	return passed;
}

int main(int argc, char **argv)
{
	int passed = 1;

	ks_init();
	test_human_size();

	passed &= test_separate_string_trailing_escape();
	passed &= test_u8_unescape_trailing_escape();

	return passed ? 0 : 1;
}
