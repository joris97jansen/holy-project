.DEFAULT_GOAL := check
.PHONY: check cuc-diff check-private-files check-python install uninstall

check-python:
	@python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || \
		{ echo 'Holy requires Python 3.11+ (python3)' >&2; exit 1; }

install uninstall: check-python
	@python3 install.py $@

# Diff against the empty tree to check all tracked content in a clean CI checkout.
check: check-private-files check-python
	git diff --check "$$(git hash-object -t tree /dev/null)" --
	python3 test_install.py

# Ignore unstaged deletions, but reject private files present on disk or staged for addition.
check-private-files: SHELL := /bin/bash
check-private-files:
	@set -e -o pipefail; \
	git ls-files --cached --ignored --exclude-per-directory=.gitignore -z | \
	while IFS= read -r -d '' file; do \
		if [[ -e "$$file" || -L "$$file" ]] || ! git diff --cached --quiet -- "$$file"; then \
			printf 'Tracked file matching .gitignore: %s\n' "$$file" >&2; exit 1; \
		fi; \
	done

# Copy unstaged tracked changes and untracked files as zero-context diffs.
cuc-diff: SHELL := /bin/bash
cuc-diff: check-private-files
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
