#!/usr/bin/env bash
# CertForge -- PsypherLabs.
# =============================================================================
#  lib/attacks.sh  --  RsaCtfTool attack catalog + interactive selector
# -----------------------------------------------------------------------------
#  This file is *sourced* by toolkit.sh. It does two jobs:
#    1. Holds a catalogue of every RsaCtfTool attack name (the value you pass
#       to `RsaCtfTool.py --attack <name>`), grouped by the weakness it targets,
#       with a one-line description and metadata flags.
#    2. Provides a picker so the user can choose one, several, or ALL attacks.
#       If `fzf` is installed you get a fuzzy multi-select; otherwise you get a
#       grouped numbered menu.
#
#  Metadata flags per entry (pipe-separated: name|group|recovers|needs|desc):
#    recovers : KEY = recovers the private key (usable to FORGE a cert)
#               MSG = recovers plaintext only (NOT usable for forging)
#               --  = utility / neither
#    needs    : ""        = just the public key
#               net       = network/API access (factordb, wolframalpha)
#               cipher    = needs ciphertext
#               multi     = needs >= 2 keys
#               multi,cipher = both
#               partial   = needs partially-known key material
#
#  >>> Reminder: every one of these only works on a *weak* key. None of them
#  >>> factor a properly generated CA key. Lab / CTF use only. <<<
# =============================================================================

# ---- group display order + human labels -------------------------------------
ATTACK_GROUP_ORDER=(close_primes general_factoring small_d small_e_partial gcd_known special_form utility multi_key)
declare -A ATTACK_GROUP_LABEL=(
  [close_primes]="Close primes (difference-of-squares family)"
  [general_factoring]="General factoring"
  [small_d]="Small private exponent d"
  [small_e_partial]="Small/structured e, or partial key info"
  [gcd_known]="GCD against known / structured primes"
  [special_form]="Special-form / known-vulnerability moduli"
  [utility]="Utility / non-factoring"
  [multi_key]="Multi-key (need >=2 keys; some need ciphertext)"
)

# ---- the catalogue ----------------------------------------------------------
# One entry per line: name|group|recovers|needs|description
ATTACK_CATALOG="$(cat <<'CATALOG'
fermat|close_primes|KEY||p and q sit close to sqrt(n) (difference of squares)
hart|close_primes|KEY||Hart's one-line variant of Fermat
lehman|close_primes|KEY||Lehman's method (bounded ratio of p/q)
londahl|close_primes|KEY||Lehman/Fermat hybrid for near-equal primes
kraitchik|close_primes|KEY||Kraitchik's congruent-squares (Fermat ancestor)
pollard_rho|general_factoring|KEY||Pollard's rho, good for a smallish factor
brent|general_factoring|KEY||Brent's speed-up of Pollard rho
pollard_p_1|general_factoring|KEY||Pollard p-1 (works when p-1 is smooth)
williams_pp1|general_factoring|KEY||Williams p+1 (works when p+1 is smooth)
ecm|general_factoring|KEY||Lenstra elliptic-curve method (one moderate factor)
ecm2|general_factoring|KEY||Alternate/parallel ECM implementation
qs|general_factoring|KEY||Quadratic Sieve (subexponential; slow)
siqs|general_factoring|KEY||Self-Initializing Quadratic Sieve (faster QS)
SQUFOF|general_factoring|KEY||Shanks' square forms factorization
dixon|general_factoring|KEY||Dixon's random-squares method
lehmer|general_factoring|KEY||Lehmer-style factoring
euler|general_factoring|KEY||Euler's method (two sum-of-squares reps)
carmichael|general_factoring|KEY||Factoring via Carmichael-function structure
XYXZ|general_factoring|KEY||Moduli of special multiplicative form
factor_2PN|general_factoring|KEY||Structured 2-power form moduli
binary_polinomial_factoring|general_factoring|KEY||Binary-polynomial factoring
classical_shor|general_factoring|KEY||Classical simulation of Shor (toy/educational)
z3_solver|general_factoring|KEY||Encode factoring as SMT, solve with z3 (tiny only)
lattice|general_factoring|KEY||Lattice-reduction factoring for structured cases
wiener|small_d|KEY||Continued-fraction attack, d < n^0.25
boneh_durfee|small_d|KEY||Lattice attack, d up to ~n^0.292
smallfraction|small_d|KEY||Small e/d fraction variant
small_crt_exp|small_d|KEY||Small CRT exponent d_p
cube_root|small_e_partial|MSG|cipher|e=3 and m^3 < n: take an integer cube root
highandlowbitsequal|small_e_partial|KEY||High/low bits of p,q equal (Coppersmith)
partial_d|small_e_partial|KEY|partial|Partial knowledge of d
partial_q|small_e_partial|KEY|partial|Partial knowledge of q
smallq|small_e_partial|KEY||q small enough to find by short search
comfact_cn|small_e_partial|KEY|cipher|Common factor between modulus and ciphertext
factordb|gcd_known|KEY|net|Look n up in factordb.com (NEEDS NETWORK)
wolframalpha|gcd_known|KEY|net|Ask WolframAlpha to factor n (NEEDS NETWORK/API)
pastctfprimes|gcd_known|KEY||GCD against primes seen in past CTFs
rapid7primes|gcd_known|KEY||GCD against Rapid7 SSL-scan primes
system_primes_gcd|gcd_known|KEY||GCD against primes from the local system/openssl
noveltyprimes|gcd_known|KEY||GCD against repunit / novelty primes
primorial_pm1_gcd|gcd_known|KEY||GCD with primorial +/- 1
factorial_pm1_gcd|gcd_known|KEY||GCD with factorial +/- 1
compositorial_pm1_gcd|gcd_known|KEY||GCD with compositorial +/- 1
mersenne_pm1_gcd|gcd_known|KEY||GCD with Mersenne numbers +/- 1
fermat_numbers_gcd|gcd_known|KEY||GCD with Fermat numbers
fibonacci_gcd|gcd_known|KEY||GCD with Fibonacci numbers
lucas_gcd|gcd_known|KEY||GCD with Lucas numbers
roca|special_form|KEY||ROCA / CVE-2017-15361 (Infineon RSALib keys)
neca|special_form|KEY||NECA: specific structured moduli
qicheng|special_form|KEY||Qi Cheng's method (special prime forms)
mersenne_primes|special_form|KEY||Moduli built from Mersenne primes
pisano_period|special_form|KEY||Factoring via Pisano-period structure
nullattack|utility|--||No-op: is the key already trivially broken?
nonRSA|utility|--||Handle non-RSA / malformed keys
common_factors|multi_key|KEY|multi|Batch-GCD: shared prime across two moduli
common_modulus_related_message|multi_key|MSG|multi,cipher|Same n, two e's, related messages
same_n_huge_e|multi_key|MSG|multi,cipher|Same n reused with coprime exponents
hastads|multi_key|MSG|multi,cipher|Hastad broadcast: e=3 across 3 moduli (CRT)
CATALOG
)"

# Return every attack name, one per line.
attack_names() { awk -F'|' 'NF{print $1}' <<<"$ATTACK_CATALOG"; }

# Is the given attack "usable for CA forging"? (recovers a KEY from just a
# public key: no ciphertext, no extra keys, no partial material needed.)
attack_is_forge_usable() {
  awk -F'|' -v a="$1" 'NF && $1==a {
    forge = ($3=="KEY" && ($4=="" )); print (forge ? "yes" : "no"); found=1
  } END { if(!found) print "no" }' <<<"$ATTACK_CATALOG"
}

# Pretty-print the whole catalogue, grouped. A leading "*" marks forge-usable.
print_catalog() {
  echo
  echo "Legend:  * = recovers a private key from the public key alone (good for forging)"
  echo "         KEY/MSG = recovers key vs plaintext   |   net/cipher/multi/partial = extra inputs needed"
  local g
  for g in "${ATTACK_GROUP_ORDER[@]}"; do
    echo
    echo "  == ${ATTACK_GROUP_LABEL[$g]} =="
    awk -F'|' -v grp="$g" 'NF && $2==grp {
      star = ($3=="KEY" && $4=="") ? "*" : " "
      tag  = $4 ? " ["$4"]" : ""
      printf "   %s %-30s %s%s\n", star, $1, $5, tag
    }' <<<"$ATTACK_CATALOG"
  done
  echo
}

# --- the picker --------------------------------------------------------------
# Sets the global SELECTED_ATTACKS to a comma-separated list, or "all".
# Honours a pre-set SELECTED_ATTACKS (so it can be scripted/tested non-interactively).
choose_attacks() {
  # If caller already pinned a value (e.g. ATTACKS=fermat ./toolkit.sh), keep it.
  if [ "${ATTACKS_PRESET:-0}" = "1" ]; then
    echo "[*] Using preset attack(s): ${SELECTED_ATTACKS}"
    return 0
  fi

  if command -v fzf >/dev/null 2>&1; then
    _choose_attacks_fzf
  else
    _choose_attacks_numbered
  fi
}

_choose_attacks_fzf() {
  local lines picks
  # Build "name\tdescription" rows, plus an ALL sentinel at the top.
  lines="$(printf 'ALL\t<run every attack: --attack all>\n'; \
           awk -F'|' 'NF{star=($3=="KEY"&&$4=="")?"* ":"  "; printf "%s\t%s%s\n",$1,star,$5}' <<<"$ATTACK_CATALOG")"
  picks="$(printf '%s\n' "$lines" \
    | fzf --multi --with-nth=1.. --delimiter='\t' \
          --header=$'TAB = select multiple, ENTER = confirm.  "* " = forge-usable.\nPick ALL or one/more specific attacks.' \
          --prompt='attack> ' \
    | cut -f1)"
  if [ -z "$picks" ]; then
    echo "[*] No change; keeping: ${SELECTED_ATTACKS}"
    return 0
  fi
  if grep -qx 'ALL' <<<"$picks"; then
    SELECTED_ATTACKS="all"
  else
    SELECTED_ATTACKS="$(paste -sd, - <<<"$picks")"
  fi
  echo "[*] Selected: ${SELECTED_ATTACKS}"
}

_choose_attacks_numbered() {
  # Print the catalogue with a stable global index.
  local -a names=()
  while IFS= read -r n; do names+=("$n"); done < <(attack_names)

  echo
  echo "Choose attack(s).  '*' marks attacks that recover a key from the public key alone."
  local g idx=0
  declare -A index_of=()
  for g in "${ATTACK_GROUP_ORDER[@]}"; do
    echo
    echo "  == ${ATTACK_GROUP_LABEL[$g]} =="
    local i
    for i in "${!names[@]}"; do
      local row name grp rec need desc star
      row="$(awk -F'|' -v a="${names[$i]}" 'NF&&$1==a{print;exit}' <<<"$ATTACK_CATALOG")"
      grp="$(cut -d'|' -f2 <<<"$row")"; [ "$grp" = "$g" ] || continue
      rec="$(cut -d'|' -f3 <<<"$row")"; need="$(cut -d'|' -f4 <<<"$row")"; desc="$(cut -d'|' -f5 <<<"$row")"
      idx=$((idx+1)); index_of["$idx"]="${names[$i]}"
      star=$([ "$rec" = "KEY" ] && [ -z "$need" ] && echo "*" || echo " ")
      printf "   %3d) %s %-28s %s%s\n" "$idx" "$star" "${names[$i]}" "$desc" "${need:+ [$need]}"
    done
  done

  echo
  echo "Enter: comma-separated numbers (e.g. 1,3,9) | attack names | 'all' | blank to keep current"
  local reply
  IFS= read -r -p "attacks> " reply || reply=""
  reply="${reply// /}"

  if [ -z "$reply" ]; then
    echo "[*] Keeping: ${SELECTED_ATTACKS}"; return 0
  fi
  if [[ "$reply" =~ ^[Aa][Ll][Ll]$ ]]; then
    SELECTED_ATTACKS="all"; echo "[*] Selected: all"; return 0
  fi

  local -a chosen=() tok
  IFS=',' read -r -a tok <<<"$reply"
  local t
  for t in "${tok[@]}"; do
    if [[ "$t" =~ ^[0-9]+$ ]]; then
      if [ -n "${index_of[$t]:-}" ]; then chosen+=("${index_of[$t]}"); else echo "[-] index $t out of range; skipped"; fi
    else
      # treat as a literal attack name; validate against the catalogue
      if attack_names | grep -qx -- "$t"; then chosen+=("$t"); else echo "[-] unknown attack '$t'; skipped"; fi
    fi
  done

  if [ "${#chosen[@]}" -eq 0 ]; then
    echo "[-] Nothing valid selected; keeping ${SELECTED_ATTACKS}"; return 0
  fi
  # de-dup while preserving order
  local -a uniq=(); declare -A seen=()
  for t in "${chosen[@]}"; do [ -n "${seen[$t]:-}" ] || { uniq+=("$t"); seen[$t]=1; }; done
  SELECTED_ATTACKS="$(IFS=,; echo "${uniq[*]}")"
  echo "[*] Selected: ${SELECTED_ATTACKS}"
}
