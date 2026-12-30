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
# macOS zsh globs select directories (/) and symlinks (@), allowing no matches (N).
install check uninstall: SHELL := /bin/zsh
install check uninstall:
	@set -e; \
	fail() { print -ru2 -- "error: $$*"; exit 1; }; \
	root=$$(pwd -P); dest=$${SKILL_DIR:-$$HOME/.agents/skills}; \
	dirs=("$$root"/projects/*(N/)); \
	if [[ -n $$PROJECT ]]; then \
		[[ $$PROJECT != */* && $$PROJECT != .* && -d $$root/projects/$$PROJECT ]] || fail "Unknown project: $$PROJECT"; \
		dirs=("$$root/projects/$$PROJECT"); \
	fi; \
	typeset -A owned links; \
	for dir in "$${dirs[@]}"; do \
		project=$${dir:t}; \
		for dst in "$$dest/$$project-"*(N@); do \
			target=$$(readlink "$$dst"); name=$${dst:t}; src=$$dir/skills/$$name; \
			if [[ $$target != "$$src" ]]; then \
				[[ -d $$src ]] || continue; \
				[[ $$target == "$$root/skills/$$name" || ( ! -e $$dst && $${target:h} == "$$dir/skills" ) ]] || continue; \
			fi; \
			owned[$$name]=$$target; \
		done; \
		[[ $@ != uninstall ]] || continue; \
		if [[ $$project == borrowser || $$project == wilson ]]; then \
			[[ -d $$dir/skills/$$project-implement-issue ]] || fail "Missing $$project-implement-issue"; \
			[[ -f $$dir/agents/reviewer.md && -r $$dir/agents/reviewer.md ]] || fail "Missing reviewer in $$dir/agents"; \
		fi; \
		for src in "$$dir"/skills/*(N/); do \
			name=$${src:t}; file=$$src/SKILL.md; dst=$$dest/$$name; \
			[[ -z $$links[$$name] ]] || fail "Duplicate skill: $$name"; \
			[[ $$name == "$$project"-* && $$name =~ '^[a-z0-9]+(-[a-z0-9]+)*$$' && $${#name} -le 64 ]] || \
				fail "Invalid skill name: $$name"; \
			[[ -f $$file && -r $$file ]] || fail "Missing or unreadable: $$file"; \
			awk -v name="$$name" '\
				NR == 1 && $$0 != "---" { exit } \
				NR > 1 && $$0 == "---" { closed=1; exit } \
				/^name:/ { names++; matches=($$0 == "name: " name) } \
				/^description: +[^ ]/ { desc=1 } \
				END { exit !(closed && names == 1 && matches && desc) }' "$$file" || \
				fail "Invalid skill frontmatter: $$file"; \
			[[ -n $$owned[$$name] || ( ! -e $$dst && ! -L $$dst ) ]] || fail "Conflicting destination: $$dst"; \
			[[ $@ != check || $$owned[$$name] == "$$src" ]] || fail "Missing or incorrect link: $$dst"; \
			links[$$name]=$$src; \
		done; \
	done; \
	for name in "$${(@k)owned}"; do \
		if [[ $@ == uninstall ]]; then \
			unlink "$$dest/$$name"; echo "Removed $$name"; \
		elif [[ -z $$links[$$name] ]]; then fail "Stale link: $$dest/$$name"; fi; \
	done; \
	if [[ $@ == check ]]; then echo "Verified $${#links} skills."; fi; \
	[[ $@ == install ]] || exit 0; \
	mkdir -p "$$dest"; \
	for name in "$${(@k)links}"; do \
		[[ $$owned[$$name] != "$$links[$$name]" ]] || continue; \
		if [[ -n $$owned[$$name] ]]; then unlink "$$dest/$$name"; fi; \
		ln -s "$$links[$$name]" "$$dest/$$name"; echo "Linked $$name"; \
	done
