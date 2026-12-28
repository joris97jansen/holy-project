#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

verify_volume() {
    local disk mounted mapper
    # The backup service can bind the verified mount over the same target.
    disk=$(readlink -e /dev/disk/by-id/scsi-0HC_Volume_71003) &&
        [[ $(lsblk -dnro TYPE,FSTYPE,UUID -- "$disk") == 'disk crypto_LUKS 11111111-1111-4111-8111-111111111111' ]] &&
        mounted=$(findmnt --uniq -rn -o MAJ:MIN,FSROOT,TARGET --target /srv/engineering) &&
        mapper=$(lsblk -dnro TYPE,FSTYPE,UUID,MAJ:MIN /dev/mapper/holy-engineering) &&
        [[ "$mapper" == "crypt ext4 22222222-2222-4222-8222-222222222222 ${mounted%% *}" ]] &&
        [[ -e "/sys/dev/block/${mounted%% *}/slaves/${disk##*/}" ]] &&
        [[ "$mounted" == "${mounted%% *} / /srv/engineering" ]] &&
        [[ -d /srv/engineering/holy-engineer && ! -L /srv/engineering/holy-engineer ]] &&
        [[ $(findmnt --uniq -rn -o TARGET --target /srv/engineering/holy-engineer) == /srv/engineering ]]
}

if ! verify_volume 2>/dev/null; then
    printf '%s\n' 'The verified engineering Volume must be unlocked and mounted.' >&2
    exit 1
fi

if [[ "${1:-}" == --check ]]; then
    exit 0
fi

if ! working_directory=$(pwd -P) ||
   [[ "$working_directory" != /srv/engineering/holy-engineer && "$working_directory" != /srv/engineering/holy-engineer/* ]] ||
   [[ $(findmnt --uniq -rn -o TARGET --target "$working_directory" 2>/dev/null) != /srv/engineering ]]; then
    cd /srv/engineering/holy-engineer
fi
exec /bin/bash --login "$@"
