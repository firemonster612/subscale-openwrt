# Checks feature-tag metadata and runs omission builds and scenarios.
# Add reusable omission checks here and add matrix rows in mk/checks.mk.

# Feature flags. features: every UTS_OMIT_ macro and featurefiles.txt row names a reference tag,
# and tools/checks/feature_layout.py holds the layout rules (AGENTS.md, "Feature tags").
# omit-builds: the tag table and per-tag CLI patches match the pinned reference, and each tag
# alone builds warning-free (one build per distinct effect; the rest build like full).
# omit-scenarios: the reference's dependency closure against ours, through the daemon's
# --help and OMIT_SCENARIOS. Balanced-tier SSH uses the full reference separately.
.PHONY: features omit-builds omit-scenarios
features:
	@python3 -I tools/features.py macros
	@python3 -I tools/checks/feature_layout.py
	@python3 -I tools/checks/feature-deps.py
omit-builds:
	python3 -I tools/features.py --check
	python3 -I tools/cli-docs.py --check-omit
	+@$(DEV_MAKE) -j$(SCENARIO_JOBS) $(addprefix omit-build-,$(shell python3 -I tools/features.py singles))
omit-build-%:
	+@$(RUN) single-$* $(DEV_MAKE) OMIT=$* all
REF_OMIT := build/ref$(VARIANT)
# Only the reference build recipe needs these tags.
ifneq ($(filter omit-scenarios $(REF_OMIT)/tailscaled $(REF_OMIT)/tailscale,$(MAKECMDGOALS)),)
REF_OMIT_TAGS := $(shell $(call feature_omit,reference-omit) 2>&1)
ifneq ($(.SHELLSTATUS),0)
$(error $(REF_OMIT_TAGS))
endif
endif
OMIT_SCENARIOS := up-status,whois-wait,cli-docs,cli-qr
SSH_SCENARIOS := ssh_hostinfo,ssh_cli,ssh_reject,ssh_transport,ssh_accept,ssh_recorders,ssh_check,ssh_revoke,ssh_check_material,ssh_publickey
ifeq ($(SSH_EXTRAS),0)
ROUTER_SSH_ENV := SUBSCALE_TEST_BASIC_SSH=1
else
SSH_SCENARIOS := $(SSH_SCENARIOS),ssh_sftp,ssh_forward
endif
$(REF_OMIT)/tailscaled $(REF_OMIT)/tailscale &: $(OMIT_STAMP)
	go build -C /src/tailscale -tags '$(subst $() ,$(comma),$(addprefix ts_omit_,$(REF_OMIT_TAGS)))' \
	    -o /work/$(REF_OMIT)/ ./cmd/tailscale ./cmd/tailscaled
omit-scenarios: build/tsharness $(OUT)/subscaled $(REF_OMIT)/tailscaled \
    $(if $(filter balanced,$(PROFILE)),$(OUT)/unit_ipn_prefs)
	python3 -I tools/checks/daemon-help.py $(REF_OMIT)/tailscaled $(OUT)/subscaled
ifneq ($(filter udptransport,$(OMIT_TAGS)),)
	python3 -I tools/checks/udp-omit.py /work/$(REF_OMIT)/tailscaled /work/$(OUT)/subscaled
endif
	REF_DIR=/work/$(REF_OMIT) OURS_BIN=/work/$(OUT)/subscaled build/tsharness all -scenarios $(OMIT_SCENARIOS)
ifeq ($(PROFILE),balanced)
	@$(RUN) unit-router-prefs ./$(OUT)/unit_ipn_prefs
ifeq ($(filter ssh,$(OMIT_TAGS)),)
	$(ROUTER_SSH_ENV) REF_DIR=/opt/ref OURS_BIN=/work/$(OUT)/subscaled build/tsharness all -scenarios $(SSH_SCENARIOS)
endif
endif

.PHONY: check-logtap-printer
check-logtap-printer: $(OUT)/unit_cli_daemon_logs
	./$(OUT)/unit_cli_daemon_logs
