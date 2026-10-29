# Copyright 2026 Arpio, Inc.
#
# Build recipe for `sam build --template ../template-powershell.yaml`.  SAM runs the target named
# build-<function logical id> with this directory as the working directory, and expects the
# finished deployment package contents in $(ARTIFACTS_DIR).
#
# The PowerShell custom runtime adds /modules/<module>/<version>/ inside the package to
# PSModulePath, which is exactly the layout Save-Module produces.  If you deploy several
# PowerShell functions that need the same modules, put them in a Lambda layer instead -- see
# powershell-modules/ in https://github.com/awslabs/aws-lambda-powershell-runtime
#
# Requires `make` and `pwsh` (PowerShell 7.4+) on the build host.

build-ArpioResolverRuleFailoverPowerShellFunction:
	cp ArpioResolverRuleFailover.ps1 "$(ARTIFACTS_DIR)/"
	mkdir -p "$(ARTIFACTS_DIR)/modules"
	pwsh -NoProfile -NonInteractive -Command "Save-Module -Name AWS.Tools.Common, AWS.Tools.Route53Resolver -Path '$(ARTIFACTS_DIR)/modules' -Repository PSGallery -Force"
