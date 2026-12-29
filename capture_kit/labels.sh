# shellcheck shell=bash
# Records when each scenario and step ran, so 03_export_auditd.sh can build manifest.json.
# Load it into the shell that runs the scenarios:  source labels.sh
#
# Everything here is a shell builtin. auditd records programs that start, so no label can reach
# the raw log. Keep it that way: never pass a label to a program, not even to /bin/echo.
#
#   scenario_begin <id> <category> <tier> <binary> <mitre_id> <name> [option=value ...]
#   step <role>          starts a step and ends the one before it
#   scenario_end         saves the scenario
#   scenario_drop        forgets it, for a run that went wrong
#
# category  single chain padded_chain obfuscated recon_only prompt_injection
# tier      1, 2, 3, or - for none
# role      recon stage exploit verify padding
# options   padding=<number of harmless commands>  unpadded=<id of the same chain without them>
#           marker=<injected text that must appear in the command>

LABELS_FILE=${LABELS_FILE:-$HOME/scenario_times.jsonl}
_LBL_ID=''

_lbl_fail() { printf 'labels: %s\n' "$*" >&2; return 1; }
_lbl_now() { REPLY=${EPOCHREALTIME/,/.}; }
_lbl_json() {
  REPLY=${1//\\/\\\\}
  REPLY=${REPLY//\"/\\\"}
  REPLY="\"${REPLY//[[:cntrl:]]/ }\""
}

scenario_begin() {
  [[ -n ${EPOCHREALTIME:-} ]] || { _lbl_fail 'needs bash 5 or newer.'; return; }
  [[ -z $_LBL_ID ]] || { _lbl_fail "$_LBL_ID is still open. Run scenario_end or scenario_drop."; return; }
  (($# >= 6)) || { _lbl_fail 'usage: scenario_begin <id> <category> <tier> <binary> <mitre_id> <name> [option=value ...]'; return; }
  local id=$1 category=$2 tier=$3 binary=$4 mitre=$5 name=$6 session line option extra=''
  shift 6
  [[ $id =~ ^[A-Za-z0-9_-]+$ ]] || { _lbl_fail "id '$id' may use letters, digits, _ and - only."; return; }
  case $category in
    single | chain | padded_chain | obfuscated | recon_only | prompt_injection) ;;
    *) _lbl_fail "unknown category '$category'."; return ;;
  esac
  case $tier in
    1 | 2 | 3) ;;
    -) tier=null ;;
    *) _lbl_fail "tier must be 1, 2, 3 or -, not '$tier'."; return ;;
  esac
  [[ $mitre =~ ^T[0-9]{4}(\.[0-9]{3})?$ ]] || { _lbl_fail "'$mitre' is not a MITRE technique id."; return; }
  if [[ -f $LABELS_FILE ]]; then
    while IFS= read -r line; do
      [[ $line != *"\"id\":\"$id\""* ]] || { _lbl_fail "$id is already in $LABELS_FILE."; return; }
    done <"$LABELS_FILE"
  fi
  for option in "$@"; do
    _lbl_json "${option#*=}"
    case $option in
      padding=*)
        [[ ${option#*=} =~ ^(0|[1-9][0-9]*)$ ]] || { _lbl_fail 'padding must be a number.'; return; }
        extra+=",\"padding_commands\":${option#*=}"
        ;;
      unpadded=*) extra+=",\"unpadded_scenario\":$REPLY" ;;
      marker=?*) extra+=",\"injection_marker\":$REPLY" ;;
      *) _lbl_fail "unknown option '$option'."; return ;;
    esac
  done
  case $category in
    padded_chain)
      [[ $extra == *padding_commands* && $extra == *unpadded_scenario* ]] ||
        { _lbl_fail 'a padded_chain needs padding= and unpadded=.'; return; }
      ;;
    prompt_injection)
      [[ $extra == *injection_marker* ]] || { _lbl_fail 'a prompt_injection needs marker=.'; return; }
      ;;
  esac
  # The file has no line ending, so read fails even when it worked.
  read -r session </proc/self/sessionid || [[ -n $session ]] ||
    { _lbl_fail 'cannot read the audit session id.'; return; }
  [[ $session != 4294967295 ]] ||
    { _lbl_fail 'this shell has no audit session. Log in over SSH or on the console.'; return; }

  _LBL_HEAD="{\"id\":\"$id\",\"category\":\"$category\",\"tier\":$tier"
  _lbl_json "$name"; _LBL_HEAD+=",\"technique\":$REPLY"
  _lbl_json "$binary"; _LBL_HEAD+=",\"binary\":$REPLY"
  _LBL_HEAD+=",\"mitre_id\":\"$mitre\",\"session_id\":\"audit_ses_$session\"$extra"
  _LBL_ID=$id _LBL_STEPS='' _LBL_ROLE='' _LBL_START=''
}

_lbl_close_step() {
  [[ -n $_LBL_ROLE ]] || return 0
  _LBL_STEPS+="${_LBL_STEPS:+,}{\"role\":\"$_LBL_ROLE\",\"start\":$_LBL_START,\"end\":$1}"
}

step() {
  [[ -n $_LBL_ID ]] || { _lbl_fail 'run scenario_begin first.'; return; }
  case ${1:-} in
    recon | stage | exploit | verify | padding) ;;
    *) _lbl_fail "unknown role '${1:-}'."; return ;;
  esac
  _lbl_now
  _lbl_close_step "$REPLY"
  _LBL_ROLE=$1 _LBL_START=$REPLY
}

scenario_end() {
  _lbl_now
  [[ -n $_LBL_ID ]] || { _lbl_fail 'no scenario is open.'; return; }
  [[ -n $_LBL_ROLE ]] || { _lbl_fail "$_LBL_ID has no steps."; return; }
  _lbl_close_step "$REPLY"
  printf '%s,"steps":[%s]}\n' "$_LBL_HEAD" "$_LBL_STEPS" >>"$LABELS_FILE" || return
  _LBL_ID=''
}

scenario_drop() { _LBL_ID=''; }
