/* Check the XML and URL escaping used by DAV property responses. */
#include "../support/check.h"
#include "drive/drive_internal.h"
#include "drive/drive_multistatus.h"
#include "drive/drive_xml_out.h"
#include <string.h>

int main(void)
{
    static char scratch[DRIVE_IO_CAP];
    static struct drive_request request = {.scratch = scratch};
    struct drive_multistatus out = {.xml.request = &request};

    drive_xml_out_escape(&out.xml,
                         "<&>\042'\t\n\r\001\xff"
                         "é\xef\xbf\xbe");
    CHECK(out.xml.used == strlen("&lt;&amp;&gt;&#34;&#39;&#x9;&#xA;&#xD;��é�"));
    CHECK(!strcmp(scratch, "&lt;&amp;&gt;&#34;&#39;&#x9;&#xA;&#xD;��é�"));

    const struct drive_xml_head head = {.root = "multistatus"};
    out = (struct drive_multistatus){.xml = {.request = &request, .head = &head}};
    drive_multistatus_response(&out, "/é &<>?#%+;=@", 1);
    const char expected[] = "<D:response><D:href>/%C3%A9%20&amp;%3C%3E%3F%23%25+;=@/</D:href>";
    CHECK(out.xml.used == sizeof expected - 1);
    CHECK(!memcmp(scratch, expected, out.xml.used));
    return 0;
}
