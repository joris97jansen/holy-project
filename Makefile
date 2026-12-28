.PHONY: check lint test config-test deps provision configure storage development backup cuc-diff

ANSIBLE_PLAYBOOK ?= ansible-playbook
PYTHON ?= python3
HOST_PLAYBOOKS := playbooks/provision.yml playbooks/configure.yml playbooks/storage.yml playbooks/development.yml playbooks/backup.yml

check:
	git diff HEAD --check
	sh -n bootstrap.sh
	bash -n scripts/ansible-vault-encryption-check.sh
	ansible-inventory -i inventory/example.yml --graph
	@set -e; for playbook in cloud.yml local.yml server.yml $(HOST_PLAYBOOKS); do \
		$(ANSIBLE_PLAYBOOK) -i inventory/example.yml --syntax-check "$$playbook"; \
	done

lint:
	yamllint --strict -d '{extends: default, rules: {line-length: disable}}' requirements.yml inventory/example.yml playbooks/*.yml tasks/*.yml .github/workflows/*.yml
	ansible-lint --offline $(HOST_PLAYBOOKS)

config-test:
	$(PYTHON) -IB scripts/test-holy-config.py -v
	$(PYTHON) -IB scripts/test-holy-package.py -v

test: config-test
	$(PYTHON) -IB scripts/test-backup-capture.py -v
	$(PYTHON) -IB scripts/test-legacy-recovery.py -v

deps:
	python -m pip install -r requirements.txt -r requirements-config.txt
	ansible-galaxy collection install -r requirements.yml

# These targets connect to real infrastructure. Supply an external inventory explicitly.
export PROJECT DEPLOYMENT CREDENTIALS INVENTORY ARGS CREATE REPAIR_PROTECTION CONSOLE_VERIFIED
provision configure storage development backup:
	$(PYTHON) -IB scripts/holy-config.py apply-from-make $@

# Copy unstaged tracked changes and untracked files as zero-context diffs.
cuc-diff: SHELL := /bin/bash
cuc-diff:
	@set -e -o pipefail; \
	command -v pbcopy >/dev/null 2>&1 || { echo 'pbcopy not found' >&2; exit 1; }; \
	tmp=$$(mktemp); \
	trap 'rm -f "$$tmp"' EXIT; \
	git diff --no-ext-diff --no-textconv --no-color --unified=0 --relative > "$$tmp"; \
	git ls-files --others --exclude-standard -z | \
	while IFS= read -r -d '' file; do \
		status=0; \
		git diff --no-index --no-ext-diff --no-textconv --no-color --unified=0 \
			-- /dev/null "$$file" >> "$$tmp" || status=$$?; \
		[ "$$status" -le 1 ] || exit "$$status"; \
	done; \
	if [ -s "$$tmp" ]; then \
		pbcopy < "$$tmp"; \
		echo 'Copied unstaged and untracked changes to the clipboard.'; \
	else \
		echo 'No unstaged or untracked changes.'; \
	fi
