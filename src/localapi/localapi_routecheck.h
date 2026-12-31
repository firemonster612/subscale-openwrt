/* LocalAPI routecheck handler and the exit suggestion's forced refresh. */
#ifndef SUBSCALE_LOCALAPI_ROUTECHECK_H
#define SUBSCALE_LOCALAPI_ROUTECHECK_H
struct localapi_req;
typedef void localapi_routecheck_reply(struct localapi_req *r);
#ifndef UTS_OMIT_ROUTECHECK
void localapi_serve_routecheck(struct localapi_req *r);
/* True if the form requested a probe and the reply is pending or already sent. */
int localapi_routecheck_probe(struct localapi_req *r, localapi_routecheck_reply *reply);
#else
static inline int localapi_routecheck_probe(struct localapi_req *r,
                                            localapi_routecheck_reply *reply)
{
    (void)r;
    (void)reply;
    return 0;
}
#endif
#endif
