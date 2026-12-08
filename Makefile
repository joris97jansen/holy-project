.PHONY: check cuc-diff

check:
	git diff HEAD --check
	sh -n bootstrap.sh
	bash -n scripts/ansible-vault-encryption-check.sh
	@set -e; for playbook in cloud.yml local.yml server.yml; do \
		ansible-playbook -i localhost, --syntax-check "$$playbook"; \
	done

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
