# TLC model checks of the bulk pipeline's protocol (docs/formal/README.md). Not part of check:
# the configurations together take about 65 minutes. TLA picks some, e.g.
# make tla TLA=PipeRx_forget.
TLA ?= $(basename $(notdir $(wildcard docs/formal/*.cfg)))
.PHONY: tla
tla:
	@sh tools/tla.sh $(TLA)
