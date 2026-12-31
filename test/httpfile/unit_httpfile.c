/* Check shared HTTP file response planning and media type inference. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "base/fmt.h"
#include "httpfile/httpfile.h"
#include <stddef.h>
#include <string.h>
#include <unistd.h>

static void validators(void)
{
    static const struct {
        const char *header;
        int64_t seconds;
    } dates[] = {
        {"Sun, 06 Nov 1994 08:49:37 GMT", 784111777},
        {"Sunday, 06-Nov-94 08:49:37 GMT", 784111777},
        {"Sun Nov  6 08:49:37 1994", 784111777},
        {"Monday, 31-Dec-68 23:59:59 GMT", 3124223999},
        {"Wednesday, 31-Dec-69 23:59:58 GMT", -2},
    };
    struct httpfile_request r = {"GET", "bytes=0-0", "", "", "", "", "", NULL};
    for (size_t i = 0; i < sizeof dates / sizeof *dates; i++) {
        r.modified = dates[i].header;
        CHECK(httpfile_plan(&r, 10, dates[i].seconds).status == 304);
        r.modified = "";
        r.ifrange = dates[i].header;
        CHECK(httpfile_plan(&r, 10, dates[i].seconds).status == 206);
        r.ifrange = "";
        r.unmodified = dates[i].header;
        CHECK(httpfile_plan(&r, 10, dates[i].seconds + 1).status == 412);
        r.unmodified = "";
    }
    r.ifnone = "*";
    CHECK(httpfile_plan(&r, 10, 784111777).status == 304);
}

static void single_range(void)
{
    struct httpfile_request r = {"GET", "bytes=1020-1027", "", "", "", "", "", NULL};
    struct httpfile_plan plan = httpfile_plan(&r, 32768, 784111777);
    CHECK(plan.status == 206 && plan.ranges.parts[0].start == 1020 && plan.length == 8);
    CHECK(!strcmp(plan.content_range, "bytes 1020-1027/32768"));
    r.range = "bytes=99999-";
    plan = httpfile_plan(&r, 32768, 784111777);
    CHECK(plan.status == 416 && !strcmp(plan.content_range, "bytes */32768"));
    CHECK(!strcmp(plan.error_body, "invalid range: failed to overlap\n"));
}

static void range_lists(void)
{
    struct httpfile_request r = {"GET", "bytes=8-, 90-91, 7 - 9, , -1", "", "", "", "", "", NULL};
    struct httpfile_plan plan = httpfile_plan(&r, 10, 784111777);
    CHECK(plan.status == 206 && plan.ranges.count == 3);
    CHECK(plan.ranges.parts[0].start == 8 && plan.ranges.parts[0].length == 2);
    CHECK(plan.ranges.parts[1].start == 7 && plan.ranges.parts[1].length == 3);
    CHECK(plan.ranges.parts[2].start == 9 && plan.ranges.parts[2].length == 1);

    r.range = "bytes=4-9,4-9";
    plan = httpfile_plan(&r, 10, 784111777);
    CHECK(plan.status == 200 && plan.length == 10 && !plan.ranges.count &&
          !plan.ranges.parts[0].start);
    r.range = "bytes=100-,200-";
    CHECK(httpfile_plan(&r, 0, 784111777).status == 200);
    r.range = "bytes=0-1,bad";
    CHECK(httpfile_plan(&r, 10, 784111777).status == 416);

    char many[sizeof "bytes=4-4" + 4 * HTTPFILE_MAX_RANGES];
    size_t at = fmt_copy(many, sizeof many, "bytes=4-4");
    for (unsigned i = 0; i < HTTPFILE_MAX_RANGES; i++)
        at += fmt_copy(many + at, sizeof many - at, ",4-4");
    r.range = many;
    plan = httpfile_plan(&r, 100, 784111777);
    CHECK(plan.status == 200 && plan.length == 100 && !plan.ranges.count &&
          !plan.ranges.parts[0].start);
}

static void body_reads(void)
{
    char path[1024], data[600], out[256];
    memset(data, 'a', sizeof data);
    data[599] = 'z';
    int fd = scratch_file(path, sizeof path, "httpfile-parts");
    CHECK(fd >= 0 && !write_all(fd, data, sizeof data));
    struct httpfile_request r = {"GET", "bytes=599-,0-509", "", "", "", "", "", NULL};
    struct httpfile_plan plan = httpfile_plan(&r, sizeof data, 784111777);
    CHECK(plan.status == 206 && plan.ranges.count == 2);
    struct httpfile_body body;
    char multipart_type[HTTPFILE_MULTIPART_TYPE_MAX];
    const char *type = "text/plain";
    uint64_t length = httpfile_body_start(&body, &plan, &type, multipart_type);
    CHECK(type == multipart_type);
    static const ssize_t pieces[] = {126, 1, 126, 256, 254, 68};
    uint64_t sent = 0;
    for (size_t i = 0; i < sizeof pieces / sizeof *pieces; i++) {
        ssize_t got = httpfile_body_next(&body, fd, out, sizeof out);
        CHECK(got == pieces[i]);
        if (i == 1)
            CHECK(out[0] == 'z');
        if (i == 3 || i == 4)
            CHECK(!memcmp(out, data, (size_t)got));
        sent += (uint64_t)got;
    }
    CHECK(httpfile_body_next(&body, fd, out, sizeof out) == 0 && sent == length);

    r.range = "bytes=598-";
    plan = httpfile_plan(&r, sizeof data, 784111777);
    type = "text/plain";
    CHECK(httpfile_body_start(&body, &plan, &type, multipart_type) == 2);
    CHECK(httpfile_body_next(&body, fd, out, sizeof out) == 2 && !memcmp(out, "az", 2));
    CHECK(httpfile_body_next(&body, fd, out, sizeof out) == 0 && !strcmp(type, "text/plain"));
    r.range = "";
    plan = httpfile_plan(&r, sizeof data, 784111777);
    CHECK(httpfile_body_start(&body, &plan, &type, multipart_type) == sizeof data);
    CHECK(httpfile_body_next(&body, fd, out, sizeof out) == sizeof out && out[0] == 'a');
    close(fd);
    CHECK(!unlink(path));
}

static void pdf_precedes_font(void)
{
    char path[1024], result[HTTPFILE_TYPE_MAX];
    int fd = scratch_file(path, sizeof path, "httpfile");
    char pdf[36] = "%PDF-1.7\n%";
    pdf[34] = 'L';
    pdf[35] = 'P';
    CHECK(fd >= 0 && !write_all(fd, pdf, sizeof pdf));
    CHECK(!strcmp(httpfile_type("document", fd, result), "application/pdf"));
    close(fd);
    CHECK(!unlink(path));
}

int main(void)
{
    validators();
    single_range();
    range_lists();
    body_reads();
    pdf_precedes_font();
    return 0;
}
