cuc-diff:
	@command -v pbcopy >/dev/null 2>&1 || (echo "error: pbcopy not found" && exit 1)
	@tmp="$$(mktemp)"; \
	trap 'rm -f "$$tmp"' EXIT; \
	git diff --no-ext-diff --no-color --unified=0 --relative > "$$tmp"; \
	git ls-files --others --exclude-standard -z | \
	while IFS= read -r -d '' file; do \
		[ -e "$$file" ] || continue; \
		[ ! -s "$$tmp" ] || printf '\n' >> "$$tmp"; \
		git diff --no-index --no-ext-diff --no-color --unified=0 -- /dev/null "$$file" >> "$$tmp"; \
		rc=$$?; \
		if [ "$$rc" -gt 1 ]; then \
			exit "$$rc"; \
		fi; \
	done; \
	if [ ! -s "$$tmp" ]; then \
		echo "No unstaged or untracked changes."; \
		exit 0; \
	fi; \
	pbcopy < "$$tmp"; \
	echo "Copied unstaged/untracked diff hunks to the clipboard."

.PHONY: cuc-diff install check uninstall
# macOS zsh supplies directory (/), symlink (@) and empty-match (N) globs.
# Compare link targets literally, including links to the old top-level layout.
install check uninstall: SHELL := /bin/zsh
install check uninstall:
	@set -e; \
	root=$$(pwd -P); mode=$@; failed=0; \
	error() { print -ru2 -- "  ERROR  $$*"; failed=1; }; \
	dirs=("$$root"/projects/*(N/)); \
	if [[ -n $$PROJECT ]]; then \
		[[ $$PROJECT != */* && $$PROJECT != .* && -d $$root/projects/$$PROJECT ]] || \
			{ error "Unknown project: $$PROJECT"; exit 1; }; \
		dirs=("$$root/projects/$$PROJECT"); \
	fi; \
	typeset -A owned links; \
	for dst in "$$HOME"/.t3/workflows/*.ts(N@) "$$HOME"/.agents/skills/*(N@); do \
		src=$$(readlink "$$dst"); kind=$${dst:h:t}; name=$${dst:t}; \
		project=$${src:h:h:t}; \
		if [[ $${src:h} == "$$root/projects/$$project/$$kind" ]]; then \
			[[ $$name == "$$project"-* && ( -z $$PROJECT || $$project == "$$PROJECT" ) ]] || continue; \
			[[ $$name == $${src:t} || ( ! -e $$dst && -e $${src:h}/$$name ) ]] || continue; \
		else \
			[[ $$src == "$$root/$$kind/$$name" ]] || continue; \
			matches=("$${^dirs}/$$kind/$$name"(N)); \
			(( $${#matches} )) || continue; \
		fi; \
		if [[ $$mode == uninstall ]]; then unlink "$$dst"; echo "Removed $$dst"; \
		else owned[$$dst]=$$src; fi; \
	done; \
	[[ $$mode != uninstall ]] || exit 0; \
	for dir in "$${dirs[@]}"; do \
		project=$${dir:t}; last=""; \
		if [[ $$mode == check ]]; then echo "$${(C)project}"; fi; \
		for src in "$$dir"/workflows/*.ts(N) "$$dir"/agents/*.md(N) "$$dir"/skills/*(N/); do \
			kind=$${src:h:t}; name=$${src:t}; file=$$src; \
			if [[ $$mode == check && $$kind != $$last ]]; then echo "  $${(C)kind}"; last=$$kind; fi; \
			if [[ $$kind == skills ]]; then file=$$src/SKILL.md; fi; \
			[[ -f $$file && -r $$file ]] || { error "Missing or unreadable: $$file"; continue; }; \
			if [[ $$kind == skills ]]; then \
				declared=$$(awk 'NR==1 && $$0!="---" {exit} NR>1 && $$0=="---" {print n; exit} /^name: / {n=substr($$0,7)}' "$$file"); \
				[[ $$declared == "$$name" ]] || { error "Skill name mismatch: $$file"; continue; }; \
			fi; \
			if [[ $$kind != agents ]]; then \
				dst=$$HOME/.agents/skills/$$name; \
				if [[ $$kind == workflows ]]; then dst=$$HOME/.t3/workflows/$$name; fi; \
				[[ -z $$links[$$dst] ]] || { error "Duplicate $$name with $$links[$$dst]"; continue; }; \
				links[$$dst]=$$src; \
				[[ $$name == "$$project"-* ]] || { error "Expected prefix $$project- on $$name"; continue; }; \
				if [[ -z $$owned[$$dst] && ( -e $$dst || -L $$dst ) ]]; then \
					error "Conflicting destination: $$dst"; continue; \
				elif [[ $$mode == check && $$owned[$$dst] != "$$src" ]]; then \
					error "Missing or incorrect link: $$dst"; continue; \
				fi; \
			fi; \
			if [[ $$mode == check ]]; then echo "    OK  $$name"; fi; \
		done; \
	done; \
	for dst in "$${(@k)owned}"; do \
		[[ -n $$links[$$dst] ]] || error "Stale link: $$dst -> $$owned[$$dst]"; \
	done; \
	(( ! failed )) || exit 1; \
	if [[ $$mode == check ]]; then echo "All filesystem checks passed."; exit 0; fi; \
	for dst in "$${(@k)links}"; do \
		src=$$links[$$dst]; \
		if [[ $$owned[$$dst] != "$$src" ]]; then \
			mkdir -p "$${dst:h}"; \
			if [[ -n $$owned[$$dst] ]]; then unlink "$$dst"; fi; \
			ln -s "$$src" "$$dst"; echo "Linked $$dst"; \
		elif [[ $${dst:h:t} == workflows && $$(stat -f %m "$$src") -gt $$(stat -f %m "$$dst") ]]; then \
			touch -h "$$dst"; \
		fi; \
	done
