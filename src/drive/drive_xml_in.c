/* Enforce Taildrive's XML budgets and encoding before handing tokens to a grammar. */
#include "drive/drive_xml_in.h"
/* Expat gates the allocation-tracker declarations on its build configuration. */
#include <expat_config.h> // IWYU pragma: keep

#include <expat.h>
#include <stddef.h>
#include <strings.h>

enum {
    DRIVE_XML_ALLOC_MAX = 128 * 1024,
};

void drive_xml_in_reject(struct drive_xml_in *p)
{
    XML_StopParser(p->parser, XML_FALSE);
}

static void doctype(void *ctx, const char *name, const char *system_id, const char *public_id,
                    int subset)
{
    (void)name;
    (void)system_id;
    (void)public_id;
    (void)subset;
    drive_xml_in_reject(ctx);
}

static void declaration(void *ctx, const char *version, const char *encoding, int standalone)
{
    (void)version;
    (void)standalone;
    if (encoding && strcasecmp(encoding, "UTF-8") != 0)
        drive_xml_in_reject(ctx);
}

int drive_xml_in_begin(struct drive_xml_in *p, const struct drive_xml_handlers *handlers)
{
    p->bytes = 0;
    p->parser = XML_ParserCreateNS("UTF-8", DRIVE_XML_NS_SEP);
    if (!p->parser)
        return -1;
    /* Input is capped below the allocation threshold. */
    XML_SetAllocTrackerMaximumAmplification(p->parser, 1.0f);
    XML_SetAllocTrackerActivationThreshold(p->parser, DRIVE_XML_ALLOC_MAX);
    XML_SetUserData(p->parser, p);
    XML_SetElementHandler(p->parser, handlers->start, handlers->end);
    XML_SetCharacterDataHandler(p->parser, handlers->chars);
    XML_SetStartCdataSectionHandler(p->parser, handlers->cdata);
    XML_SetStartDoctypeDeclHandler(p->parser, doctype);
    XML_SetXmlDeclHandler(p->parser, declaration);
    return 0;
}

int drive_xml_in_feed(struct drive_xml_in *p, const void *data, size_t len)
{
    if (len > DRIVE_XML_BODY_MAX - p->bytes)
        return -1;
    p->bytes += len;
    return XML_Parse(p->parser, data, (int)len, XML_FALSE) == XML_STATUS_OK ? 0 : -1;
}

int drive_xml_in_finish(struct drive_xml_in *p)
{
    return XML_Parse(p->parser, "", 0, XML_TRUE) == XML_STATUS_OK ? 0 : -1;
}

void drive_xml_in_close(struct drive_xml_in *p)
{
    XML_ParserFree(p->parser);
    p->parser = NULL;
}
