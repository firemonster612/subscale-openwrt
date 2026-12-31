# Discovers native and cross unit tests and links them with per-test overrides.
# Add test sources under test/<module>/ and per-test link overrides here when needed.

# The pipeline (test/pipe/) needs the cipher helpers.
ifeq ($(CRYPTO_WORKERS),0)
UNIT_SOURCES := $(filter-out test/pipe/% test/magic/unit_pipe_gso.c,$(UNIT_SOURCES))
endif
# These fixtures need the default 1,024-peer tables: hundreds of peers or routes, or records
# of tens of KiB. A build with fewer peers (the eco tier) leaves them out.
ifneq ($(MAX_PEERS),)
UNIT_SOURCES := $(filter-out $(addprefix test/,engine/unit_engine_dns_os.c engine/unit_engine_routes.c \
    ipn/unit_ipn_routecheck.c netmap/unit_netmap_debug_filter.c netmap/unit_netmap_in_place.c \
    netmap/unit_netmap_json.c netmap/unit_netmap_limit.c os/unit_router.c),$(UNIT_SOURCES))
endif
# Tests live in test/<dir>/ mirroring src/, but binaries stay flat in $(OUT) for the harness.
UNIT_BASENAMES := $(notdir $(ALL_UNIT_SOURCES))
ifneq ($(words $(UNIT_BASENAMES)),$(words $(sort $(UNIT_BASENAMES))))
DUPLICATE_UNITS := $(sort $(foreach name,$(UNIT_BASENAMES),$(if $(word 2,$(filter $(name),$(UNIT_BASENAMES))),$(name))))
$(error Duplicate unit test basenames $(DUPLICATE_UNITS). Rename one source for each duplicate)
endif
UNITS := $(addprefix $(OUT)/,$(basename $(notdir $(UNIT_SOURCES))))
RUN_UNITS := $(UNITS)
ifneq ($(UNIT_MODULE),)
RUN_UNITS := $(addprefix $(OUT)/,$(basename $(notdir $(filter test/$(UNIT_MODULE)/%,$(UNIT_SOURCES)))))
endif
vpath unit_%.c $(sort $(dir $(UNIT_SOURCES)))
UNIT_GATE ?= run-unit
ifeq ($(VENDOR_TOOLCHAIN),yes)
UNIT_EXEC := qemu-aarch64 -L $(SDK_ROOTFS)
endif

.PHONY: unit run-unit
ifeq ($(PRODUCT_UNAVAILABLE),yes)
run-unit:
	@$(RUN) $(UNIT_GATE) --skip '$(SDK_REASON)'
else ifeq ($(TOOLCHAIN):$(UNIT_EXEC),cross:)
run-unit:
	@$(RUN) $(UNIT_GATE) --skip 'No runner for the selected cross toolchain.'
else
ifeq ($(TOOLCHAIN),cross)
# The emulator cannot translate every kernel request, so a unit may skip a case here that the
# native run covers. Its SKIP line stays in the log; the step still counts as run.
UNIT_SKIP_STATUS := 0
else
# Natively every unit must run: one that skips makes the step a skip, which fails when skips
# are forbidden.
UNIT_SKIP_STATUS := 77
endif
run-unit: $(RUN_UNITS)
	$(if $(RUN_UNITS),,$(error No enabled unit tests in test/$(UNIT_MODULE)/. Choose a module with unit tests in this profile.))
	# Suites can build in parallel, but their fixtures share ports and hostname.
	@$(RUN) $(UNIT_GATE) flock --close build/unit-network.lock sh -c 'skipped=0; for unit do \
	    result=0; $(UNIT_EXEC) "./$$unit" || result=$$?; \
	    case $$result in 0) ;; 77) skipped=$(UNIT_SKIP_STATUS) ;; *) exit $$result ;; esac; \
	    done; exit $$skipped' sh $(RUN_UNITS)
endif

unit:
	$(if $(strip $(MODULE)),,$(error Use make unit MODULE=<name> to select a test directory.))
	+@$(DEV_MAKE) PROFILE=$(call shell_quote,$(PROFILE)) UNIT_MODULE=$(MODULE) run-unit

# Benchmarks run by hand on the CPU in question; see each header.
$(OUT)/bench_crypto: test/crypto/bench_crypto.c test/support/bench.h $(LIBOBJECTS) $(BUILD_STAMP) | $(OUT)
	$(BUILD_CC) $(UTS_CPPFLAGS) $(UTS_CFLAGS) $(UTS_LDFLAGS) $(filter %.c %.o,$^) $(LDLIBS) -o $@
	$(STRIP) $@
$(OUT)/bench_system: test/os/bench_system.c test/support/bench.h \
                     $(addprefix $(OUT)/obj/base/,fmt.o hex.o) $(BUILD_STAMP) | $(OUT)
	$(BUILD_CC) $(UTS_CPPFLAGS) $(UTS_CFLAGS) $(UTS_LDFLAGS) $(filter %.c %.o,$^) $(LDLIBS) -o $@
	$(STRIP) $@

$(UNITS): mk/unit.mk

# Keep calls visible to the linker in objects used by tests with --wrap.
$(OUT)/nolto/ipn/ipn_tka_kdf.o: private NOLTO_DEFS := -DIPN_TKA_KDF_TIMEOUT_MS=300
# The eco and balanced tiers' status --web stub, checked in any build.
$(OUT)/nolto/cli/cli_status.o: private NOLTO_DEFS := -DUTS_NO_STATUS_WEB
$(OUT)/nolto/%.o: src/%.c $(OUT)/obj/%.o Makefile mk/unit.mk $(BUILD_STAMP) | $(OUT)
	@mkdir -p $(@D)
	$(BUILD_CC) $(UTS_CPPFLAGS) $(NO_LTO) $(NOLTO_DEFS) -c $< -o $@

# WRAP_ lists symbols intercepted by the test. NOLTO_ lists objects rebuilt with -fno-lto.
# REPLACE_ lists production object paths or patterns whose definitions the test supplies.
WRAP_unit_netlog := logtail_audit_post
NOLTO_unit_netlog := netlog/netlog.o
WRAP_unit_netlog_endpoint := netlog_active netlog_physical
NOLTO_unit_netlog_endpoint := magic/magic_netlog.o
WRAP_unit_cli_https := cli_tcp_connect poll
WRAP_unit_cli_status := connect
NOLTO_unit_cli_status := cli/cli_http.o
NOLTO_unit_cli_status_no_web := cli/cli_status.o
NOLTO_unit_cli_https := base/loop.o cli/cli_https.o cli/cli_poll.o
WRAP_unit_cli_oauth := cli_remote_request cli_tcp_connect crypto_wipe
NOLTO_unit_cli_oauth := cli/cli_https.o cli/cli_login_keys.o cli/cli_oauth.o
WRAP_unit_crypto_backend := OPENSSL_init_crypto
WRAP_unit_drive_supervisor := proc_spawn_group getuid geteuid
NOLTO_unit_drive_supervisor := drive/drive_launch.o
WRAP_unit_peerapi_drive_proxy := drive_supervisor_endpoint
NOLTO_unit_peerapi_drive_proxy := peerapi/peerapi_drive.o
WRAP_unit_ssh_probe := execl geteuid
WRAP_unit_ssh_listener := hostinfo_selinux_probe
WRAP_unit_ssh_process := getpwnam_r pipe2 syscall
WRAP_unit_serve_file := syscall
WRAP_unit_loop_child := syscall epoll_ctl
WRAP_unit_magic_udp := syscall
WRAP_unit_magic_bind_health := sock_udp_open
NOLTO_unit_magic_bind_health := magic/magic_socket.o
WRAP_unit_magic_udp_rx := recvmsg
ifneq ($(CRYPTO_WORKERS),0)
WRAP_unit_wg_bulk := sched_getaffinity EVP_CIPHER_CTX_free
# The pipeline's units answer its calls into magicsock.
WRAP_unit_pipe := magic_pipe_watch magic_pipe_lend magic_pipe_give_back magic_pipe_direct \
    magic_pipe_sent magic_pipe_count magic_pipe_fallback
WRAP_unit_pipe_backpressure := syscall poll magic_pipe_sent
WRAP_unit_pipe_gso := udp_batch_send
WRAP_unit_pipe_tx_stop := udp_batch_send poll
WRAP_unit_pipe_tx_keys := pipe_crew_start pipe_lane_exit wg_lease_seal
WRAP_unit_pipe_stall := wg_lease_seal wg_lease_open magic_pipe_watch magic_pipe_lend \
    magic_pipe_give_back magic_pipe_direct
WRAP_unit_pipe_stray := pthread_create magic_pipe_watch magic_pipe_direct magic_pipe_sent \
    magic_pipe_count magic_pipe_fallback wg_lease_input
WRAP_unit_pipe_handover := magic_pipe_watch magic_pipe_lend magic_pipe_give_back \
    magic_pipe_direct magic_pipe_sent magic_pipe_count magic_pipe_fallback wg_lease_input
WRAP_unit_pipe_wipe := pipe_crew_start wg_lease_open magic_pipe_watch magic_pipe_lend \
    magic_pipe_give_back magic_pipe_direct
NOLTO_unit_pipe_backpressure := base/udp_batch.o
WRAP_unit_wg_level := sched_getaffinity syscall
WRAP_unit_magic_udp += wg_workers_wait_send
NOLTO_unit_magic_udp := magic/magic_udp.o
endif
WRAP_unit_tun := ioctl poll
WRAP_unit_quad100 := conn_dial_bare
WRAP_unit_tun_stats := if_nametoindex socket sendto
WRAP_unit_cli_serve_interrupt := poll
WRAP_unit_doctor_ethtool := ioctl
WRAP_unit_tka_store := unlink
WRAP_unit_taildrop_compare := pread
WRAP_unit_taildrop_list := readdir
WRAP_unit_peerapi_taildrop := readdir
WRAP_unit_cli_file_get_no_links := link linkat
WRAP_unit_engine_tun := ioctl
WRAP_unit_engine_filter := engine_netstack_input
WRAP_unit_engine_connreject := loop_now loop_timer_set
NOLTO_unit_engine_connreject := engine/engine_connreject.o
WRAP_unit_dns_doh_lifetime := mmap munmap
WRAP_unit_dns_os_apply := dns_os_find_command proc_command_run
NOLTO_unit_dns_os_apply := dns/dns_os_direct.o os/hostinfo_selinux.o
WRAP_unit_dns_nm_health := sd_bus_load
NOLTO_unit_dns_nm_health := dns/dns_os_nm.o
WRAP_unit_ipn_captive := ipn_state ipn_current_prefs ipn_netmap netmon_can_probe_captive httpc_start
NOLTO_unit_ipn_captive := ipn/ipn_captive.o httpc/captive.o
WRAP_unit_dns_resolved := dlopen dlsym __dlsym_time64 if_nametoindex
NOLTO_unit_dns_resolved := base/sd_bus.o dns/dns_os_resolved.o

# DoH bootstrap dials timed on the virtual clock.
WRAP_unit_dns_doh_stagger := conn_dial
NOLTO_unit_dns_doh_stagger := dns/dns_doh.o

# The home DERP choice with DERP frame times answered by the test.
WRAP_unit_magic_home := magic_derp_activity
NOLTO_unit_magic_home := magic/magic_home.o

# DERP region connections over a derpconn faked by the test.
WRAP_unit_magic_derp := derpconn_start derpconn_close derpconn_note_preferred derpconn_busy \
    derpconn_send
NOLTO_unit_magic_derp := magic/magic_derp.o magic/magic_derp_send.o

# Counts the X25519s behind each disco shared secret.
WRAP_unit_magic_preauth_paths := crypto_box_beforenm
NOLTO_unit_magic_preauth_paths := magic/magic_disco_key.o magic/magic_endpoint.o

# A DERP connection whose TLS layer the test can make refuse writes.
WRAP_unit_derpconn := tls_write send
NOLTO_unit_derpconn := derp/derpconn_tx.o

# Tailnet lock's backend with control's RPCs and the disablement KDF answered by the test.
# The KDF child's timeout is 300 ms here.
IPN_TKA_WRAP := control_noise_post control_set_peer_filter control_refilter ipn_reconfig
IPN_TKA_NOLTO := $(addprefix ipn/,ipn_tka.o ipn_tka_rpc.o ipn_tka_sync.o ipn_tka_change.o \
    ipn_tka_init.o ipn_tka_sign.o ipn_tka_modify.o ipn_tka_disable.o ipn_tka_kdf.o)
WRAP_unit_ipn_tka := $(IPN_TKA_WRAP)
NOLTO_unit_ipn_tka := $(IPN_TKA_NOLTO)
WRAP_unit_ipn_tka_bound := $(IPN_TKA_WRAP)
NOLTO_unit_ipn_tka_bound := $(IPN_TKA_NOLTO)
WRAP_unit_ipn_tka_change := $(IPN_TKA_WRAP)
NOLTO_unit_ipn_tka_change := $(IPN_TKA_NOLTO)
WRAP_unit_ipn_tka_disable := $(IPN_TKA_WRAP) tka_disablement_kdf syscall
NOLTO_unit_ipn_tka_disable := $(IPN_TKA_NOLTO)

# LocalAPI tailnet lock with backend changes and a long log supplied by the test.
WRAP_unit_localapi_tka := ipn_tka_change ipn_start ipn_tka_active ipn_tka_authority \
    tka_store_chain_count tka_store_get
NOLTO_unit_localapi_tka := localapi/localapi_tka_write.o localapi/localapi_backend.o \
    localapi/localapi_tka.o ipn/ipn_tka_status.o

# The DERP diagnostic over a netmap, probes and relays answered by the test.
WRAP_unit_localapi_debug_derp := ipn_netmap derp_probe derp_probe_cancel derpconn_start \
    derpconn_close derpconn_busy derpconn_server_key
NOLTO_unit_localapi_debug_derp := localapi/localapi_debug_derp.o
# /status and InitialStatus's Status over a netmap the test supplies.
WRAP_unit_localapi_status_writers := ipn_netmap
NOLTO_unit_localapi_status_writers := localapi/localapi_status.o localapi/localapi_status_values.o \
    localapi/localapi_info.o
# An operator's serve-config over a netmap the test supplies.
WRAP_unit_localapi_serve := ipn_netmap
NOLTO_unit_localapi_serve := ipn/ipn_serve.o
WRAP_unit_localapi_file_targets := ipn_netmap ipn_state send
NOLTO_unit_localapi_file_targets := localapi/localapi_file_targets.o
# Encoded replies from a handler the test supplies, with sends it can hold back.
WRAP_unit_localapi_steps := localapi_serve_whois send
NOLTO_unit_localapi_steps := localapi/localapi_routes.o

# Probe hostinfo's distro files.
WRAP_unit_hostinfo := open access
NOLTO_unit_hostinfo := os/hostinfo.o

# Advance virtual time during a state file write.
WRAP_unit_ipn_debug := fsync
NOLTO_unit_ipn_debug := base/atomic_file.o

# PingRequest answers with the engine's pings and control's requests answered by the test.
WRAP_unit_ipn_ping := engine_ping engine_ping_cancel control_noise_request \
    control_noise_post control_ping_resume httpc_start
NOLTO_unit_ipn_ping := ipn/ipn_ping.o ipn/ipn_ping_http.o
WRAP_unit_localapi_web := ipn_netmap ipn_current_prefs control_noise_request control_noise_cancel
NOLTO_unit_localapi_web := localapi/localapi_web_auth.o localapi/localapi_web_identity.o localapi/localapi_web_api.o
WRAP_unit_localapi_c2n_netmap := ipn_netmap
NOLTO_unit_localapi_c2n_netmap := localapi/localapi_c2n_netmap.o
WRAP_unit_localapi_c2n_remoteconfig := ipn_current_prefs control_noise_post
NOLTO_unit_localapi_c2n_remoteconfig := localapi/localapi_c2n.o localapi/localapi_c2n_remoteconfig.o

WRAP_unit_ipn_routecheck := engine_routecheck_ping ipn_netmap magic_ping_cancel \
    netmap_routecheck_snapshot loop_timer_set loop_timer_stop
NOLTO_unit_ipn_routecheck := ipn/ipn_routecheck.o

# Capture the live status callback while retaining the real cache startup.
WRAP_unit_ipn_cache := control_start
NOLTO_unit_ipn_cache := ipn/ipn_control.o


# acme_get with the cache, domain and order answered by the test.
WRAP_unit_acme_pending := acme_domain acme_domain_funnel acme_store_read acme_pair_renew \
    acme_previous acme_store_account acme_order_init acme_order_take_action
NOLTO_unit_acme_pending := acme/acme.o

# The tracker with the backend's prefs, state and login error answered by the test.
WRAP_unit_ipn_health_track := ipn_current_prefs ipn_state ipn_login_error ipn_forwarding_broken \
    ipn_notify_health
NOLTO_unit_ipn_health_track := ipn/ipn_health_track.o

# Fixed BrokenSince wall times, so the serialized ETags are constant.
WRAP_unit_ipn_health_watch := loop_wall_clock
NOLTO_unit_ipn_health_watch := health/health.o

# The backend's login flow with control and the engine answered by the test, and prefs saves
# counted.
WRAP_unit_ipn_backend := control_start control_shutdown control_set_paused control_set_hostinfo \
    control_set_endpoints control_logout control_login engine_reconfig ipn_save_prefs loop_now
NOLTO_unit_ipn_backend := ipn/ipn.o ipn/ipn_control.o ipn/ipn_health_track.o ipn/ipn_session.o \
    ipn/ipn_tka_wrap.o health/health.o

WRAP_unit_app_retry := control_start
NOLTO_unit_app_retry := ipn/ipn_control.o

# Logtail uploads and, for bugreport, the doctor are answered by the test.
LOGTAIL_HELD := logtail/logtail_upload.o logtail/logtail_id.o
REPLACE_unit_logtail_room := $(LOGTAIL_HELD)
REPLACE_unit_localapi_bugreport := $(LOGTAIL_HELD) doctor/%
WRAP_unit_localapi_bugreport_lock := ipn_tka_active ipn_netmap
NOLTO_unit_localapi_bugreport_lock := localapi/localapi_bugreport.o ipn/ipn_tka_status.o

# The test answers magicsock's disco transmit side.
REPLACE_unit_magic_relay := magic/magic_disco_tx.o
REPLACE_unit_magic_relay_bounds := magic/magic_disco_tx.o
REPLACE_unit_magic_endpoint := magic/magic_disco_tx.o
REPLACE_unit_magic_pmtu := magic/magic_disco_tx.o

# Inject request padding for the overflow test before the writer emits any JSON.
WRAP_unit_control_request := json_w_init
NOLTO_unit_control_request := control/control_request.o

UNIT_KEEP_SYMBOLS := unit_logtail_room unit_localapi_bugreport unit_magic_relay \
    unit_magic_relay_bounds unit_magic_endpoint unit_magic_pmtu unit_control_request

# The pipeline's units build src/pipe/ with the pipeline on in every tier, and without LTO so
# their --wrap stubs see its calls into magicsock.
# The ring fixtures exercise both sides even when the product only sends.
PIPE_UNIT_FLAGS := -DUTS_DATAPATH_PIPELINE $(if $(filter 0,$(PIPE_RX_DEPTH)),-UPIPE_RX_DEPTH)
PIPE_UNIT_SOURCES := $(filter test/pipe/% test/magic/unit_pipe_gso.c,$(UNIT_SOURCES))
PIPE_UNITS := $(addprefix $(OUT)/,$(basename $(notdir $(PIPE_UNIT_SOURCES))))
PIPE_UNIT_OBJECTS := $(patsubst src/%.c,$(OUT)/pipe-unit/%.o,$(wildcard src/pipe/*.c))
$(OUT)/pipe-unit/%.o: src/%.c Makefile mk/unit.mk $(BUILD_STAMP) | $(OUT)
	@mkdir -p $(@D)
	$(BUILD_CC) $(UTS_CPPFLAGS) $(PIPE_UNIT_FLAGS) $(NO_LTO) -MMD -MP -c $< -o $@
-include $(wildcard $(PIPE_UNIT_OBJECTS:.o=.d))
$(PIPE_UNITS): private UTS_CPPFLAGS += $(PIPE_UNIT_FLAGS)
$(PIPE_UNITS): $(PIPE_UNIT_OBJECTS)
$(foreach unit,$(PIPE_UNITS),$(eval REPLACE_$(notdir $(unit)) := pipe/%))

# A NOLTO object the profile omits stays out: its header's stubs stand in for it.
unit_objects = $(filter-out $(addprefix $(OUT)/obj/,$(NOLTO_$(1)) $(REPLACE_$(1))),$(LIBOBJECTS)) \
    $(patsubst $(OUT)/obj/%,$(OUT)/nolto/%,$(filter $(addprefix $(OUT)/obj/,$(NOLTO_$(1))),$(LIBOBJECTS)))

# A --wrap stub also catches the calls shared libraries make, so they must see the symbol.
link_unit = $(BUILD_CC) $(UTS_CPPFLAGS) $(filter-out -fvisibility=hidden,$(UTS_CFLAGS)) $(UTS_LDFLAGS) -MMD -MP -MT $@ \
    $(foreach fn,$(WRAP_unit_$*),-Wl$(comma)--wrap=$(fn)) $(filter %.c %.o,$^) $(LDLIBS) -o $@

$(addprefix $(OUT)/,$(UNIT_KEEP_SYMBOLS)): $(OUT)/unit_%: unit_%.c $$(call unit_objects,unit_$$*) $(BUILD_STAMP) | $(OUT)
	$(link_unit)

STRIPPED_UNITS := $(filter-out $(addprefix $(OUT)/,$(UNIT_KEEP_SYMBOLS)),$(UNITS))
$(STRIPPED_UNITS): $(OUT)/unit_%: unit_%.c $$(call unit_objects,unit_$$*) $(BUILD_STAMP) | $(OUT)
	$(link_unit)
	$(STRIP) $@

-include $(wildcard $(addsuffix .d,$(UNITS)))

# Flag reads are compiled only into the CLI catalogue unit test.
$(GEN)/cli_flag_reads.inc: tools/cli-flag-reads.py tools/c_source.py src/cli/cli_commands.h $(filter src/cli/%.c,$(SOURCES)) $(OMIT_STAMP)
	@mkdir -p $(@D)
	python3 -I $< $@ src/cli/cli_commands.h $(filter src/cli/%.c,$(SOURCES))
test/cli/unit_cli_catalogue.c: $(GEN)/cli_flag_reads.inc
$(OUT)/unit_cli_catalogue: $(GEN)/cli_flag_reads.inc
