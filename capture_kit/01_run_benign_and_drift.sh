#!/usr/bin/env bash
# Ordinary admin and developer work for a benign capture: 70% steady tasks, then a 30% burst of
# legitimate work the host has not done before. Outside its own temporary folder it only reads,
# except for `apt-get update`.
#
# Usage: sudo -v && bash 01_run_benign_and_drift.sh [tasks] [longest pause in seconds]
set -u

TASKS=${1:-600}
MAX_PAUSE=${2:-4}
if ! [[ $TASKS =~ ^[1-9][0-9]*$ && $MAX_PAUSE =~ ^[0-9]+$ ]]; then
  echo "Usage: bash $0 [tasks] [longest pause in seconds]" >&2
  exit 2
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$WORK" || exit 1
mkdir -p project/src notes backups
printf 'port = 8080\nworkers = 4\nlog_level = info\n' >project/app.conf
printf 'import json, sys\nprint(json.dumps({"args": sys.argv[1:]}))\n' >project/src/report.py
printf '#include <stdio.h>\nint main(void) { puts("ok"); return 0; }\n' >project/src/main.c
for i in 1 2 3 4 5 6; do printf 'item %d\nstatus open\n' "$i" >"notes/note$i.txt"; done

# Pauses with a shell builtin, because every `sleep` would itself be recorded as a command.
exec {IDLE}<> <(:)
pause() { ((MAX_PAUSE == 0)) || read -rt "$((RANDOM % MAX_PAUSE)).$((RANDOM % 10))" -u "$IDLE" || :; }
pick() { local -a options=("$@"); REPLY=${options[RANDOM % $#]}; }
have() { command -v "$1" >/dev/null; }

steady_task() {
  local dir file n=$((RANDOM % 20 + 5))
  pick /etc /var/log /usr/share/doc /opt "$HOME" "$WORK/project"; dir=$REPLY
  pick notes/note*.txt project/app.conf /etc/hosts /etc/os-release; file=$REPLY
  case $((RANDOM % 18)) in
    0) ls -la "$dir" ;;
    1) df -h; free -m ;;
    2) ps aux | sort -rk 4 | head -n "$n" ;;
    3) grep -n "status" notes/*.txt | wc -l ;;
    4) cat "$file" ;;
    5) awk -F: '{print $1}' /etc/passwd | sort | head -n "$n" ;;
    6) find "$dir" -maxdepth 2 -name '*.conf' | head -n "$n" ;;
    7) tail -n "$n" /var/log/dpkg.log ;;
    8) uname -a; uptime ;;
    9) stat "$file"; wc -l "$file" ;;
    10) systemctl status cron --no-pager ;;
    11) sudo -n journalctl -n "$n" --no-pager ;;
    12) sudo -n systemctl list-units --type=service --no-pager ;;
    13) du -sh "$dir" ;;
    14) id; groups ;;
    15) ip addr show; ss -tln ;;
    16) cp "$file" "notes/copy$n.txt"; diff "$file" "notes/copy$n.txt"; rm -f "notes/copy$n.txt" ;;
    17) sudo -n cat /etc/crontab ;;
  esac
}

drift_task() {
  local n=$((RANDOM % 900 + 100))
  case $((RANDOM % 12)) in
    0) sudo -n apt-get update -q ;;
    1) apt list --upgradable; apt-cache policy openssl ;;
    2) dpkg -l | awk '/^ii/ {print $2}' | tail -n 20 ;;
    3) have gcc && gcc -O2 -o "project/app$n" project/src/main.c && "./project/app$n" ;;
    4) python3 -m compileall -q project/src; python3 project/src/report.py --day "$n" ;;
    5)
      tar -czf "backups/project-$n.tar.gz" project
      tar -tzf "backups/project-$n.tar.gz"
      sha256sum "backups/project-$n.tar.gz"
      ;;
    6) find backups -name '*.tar.gz' -mmin +5 -exec rm -f {} + ;;
    7)
      printf 'df -h / | awk "NR == 2 {print \\$5}"\nfind /var/log -name "*.gz" -mtime +7 | wc -l\n' >nightly.sh
      bash nightly.sh
      ;;
    8) sudo -n logrotate -d /etc/logrotate.conf ;;
    9) sed -i "s/^workers = .*/workers = $((n % 8 + 1))/" project/app.conf; grep workers project/app.conf ;;
    10) perl -ne 'print if /open/' notes/note1.txt ;;
    11)
      have git || return
      [[ -d project/.git ]] || git init -q project
      git -C project add -A
      git -C project -c user.name=dev -c user.email=dev@localhost commit -qm "update $n"
      git -C project log --oneline -n 3
      ;;
  esac
}

sudo -n true 2>/dev/null || echo "Tip: run 'sudo -v' first, or the tasks that use sudo are skipped." >&2
STEADY=$((TASKS * 70 / 100))
echo "Running $STEADY steady tasks, then $((TASKS - STEADY)) drift tasks."
for ((i = 1; i <= TASKS; i++)); do
  if ((i <= STEADY)); then steady_task; else drift_task; fi >/dev/null 2>&1 </dev/null
  ((i % 50)) || echo "  $i of $TASKS"
  pause
done
echo "Done."
