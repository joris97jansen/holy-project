# Copy unstaged tracked changes and nonignored untracked files as zero-context diffs.
.PHONY: cuc-diff
cuc-diff:
	@/usr/bin/env -u BASH_ENV /bin/bash -euo pipefail -c '\
	  umask 077; \
	  for setting in $${!GIT_@}; do unset "$$setting"; done; \
	  export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null; \
	  export GIT_NO_REPLACE_OBJECTS=1 GIT_NO_LAZY_FETCH=1 GIT_OPTIONAL_LOCKS=0; \
	  git_safe() { git -c core.fsmonitor=false "$$@"; }; \
	  root="$$(git_safe rev-parse --show-toplevel)"; \
	  here="$$(pwd -P)"; \
	  if [[ "$$here" != "$$root" ]]; then \
	    printf "%s\n" "error: run make cuc-diff from the repository root" >&2; exit 1; \
	  fi; \
	  if ! command -v pbcopy >/dev/null 2>&1; then \
	    printf "%s\n" "error: make cuc-diff requires macOS pbcopy" >&2; exit 1; \
	  fi; \
	  if git_safe config --includes --get-regexp "^filter\." >/dev/null; then \
	    printf "%s\n" "error: repository Git filters can change the scanned diff bytes" >&2; exit 1; \
	  else \
	    config_status=$$?; if [[ $$config_status != 1 ]]; then exit "$$config_status"; fi; \
	  fi; \
	  python3 -I -B scripts/check_secrets.py --candidate; \
	  scratch="$$(mktemp -d "$${TMPDIR:-/tmp}/cuc-diff.XXXXXXXX")"; \
	  trap '\''rm -rf -- "$$scratch"'\'' EXIT; \
	  trap "exit 129" HUP; trap "exit 130" INT; trap "exit 143" TERM; \
	  git_safe diff --no-ext-diff --no-textconv --no-color --unified=0 -- > "$$scratch/diff"; \
	  git_safe ls-files --others --exclude-standard -z > "$$scratch/files"; \
	  while IFS= read -r -d "" file; do \
	    if [[ ! -f "$$file" || -L "$$file" ]]; then \
	      printf "%s\n" "error: an untracked file is missing or unsupported" >&2; exit 1; \
	    fi; \
	    if git_safe diff --no-index --no-ext-diff --no-textconv --no-color --unified=0 \
	        -- /dev/null "$$file" > "$$scratch/untracked" 2> "$$scratch/git-error"; then \
	      :; \
	    else \
	      diff_status=$$?; \
	      if [[ $$diff_status != 1 || -s "$$scratch/git-error" ]]; then \
	        cat "$$scratch/git-error" >&2; exit "$$diff_status"; \
	      fi; \
	    fi; \
	    if [[ -s "$$scratch/untracked" ]]; then \
	      cat "$$scratch/untracked" >> "$$scratch/diff"; \
	    fi; \
	  done < "$$scratch/files"; \
	  if [[ ! -s "$$scratch/diff" ]]; then \
	    printf "%s\n" "No unstaged or untracked changes."; exit 0; \
	  fi; \
	  pbcopy < "$$scratch/diff"; \
	  printf "%s\n" "Copied unstaged/untracked diff hunks to the clipboard."'
