#!/bin/sh
# Autodeploy KTT: VPS menarik dari GitHub (tanpa SSH, tanpa secret).
# Berjalan di container alpine "ktt-autodeploy" di VPS srv2116611.
#   /web     = /srv/platform-ktt (produksi, dibind-mount ke nginx platform-ktt)
#   /backups = /root/ktt-backups (backup + status)
# Tiap INTERVAL detik: cek commit terbaru branch produksi (dimajukan oleh workflow
# "Rilis produksi KTT" setelah uji lolos dan disetujui direktur). Bila berubah, unduh
# index.html + img/* pada commit itu, cocokkan hash blob git, lalu pasang hanya
# berkas yang isinya berbeda, secara atomik, dengan backup sebelumnya.
# pengelola.html dan berkas lain di /web tidak disentuh; berkas tidak dihapus.
set -u
REPO="${REPO:-ziausshamad05/ktt-tmp-5}"
BRANCH="${BRANCH:-produksi}"
INTERVAL="${INTERVAL:-120}"
WEB="${WEB:-/web}"
BK="${BK:-/backups}"
STATE="$BK/autodeploy.last"
API="https://api.github.com/repos/$REPO"
RAW="https://raw.githubusercontent.com/$REPO"
UA="ktt-autodeploy"

log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*"; }

# hash blob git: sha1("blob <ukuran>\0" + isi)
git_blob_sha() { { printf 'blob %s\0' "$(wc -c < "$1" | tr -d ' ')"; cat "$1"; } | sha1sum | cut -d' ' -f1; }

deploy() {
  SHA="$1"
  S="$BK/.staging-$SHA"
  rm -rf "$S"; mkdir -p "$S/img"
  TREE="$S/.tree.json"
  curl -fsS --max-time 60 -A "$UA" "$API/git/trees/$SHA?recursive=1" -o "$TREE" || { log "GAGAL ambil tree $SHA"; return 1; }
  # daftar: path<TAB>blobsha untuk index.html dan img/*
  jq -r '.tree[] | select(.type=="blob") | select(.path=="index.html" or (.path|startswith("img/"))) | "\(.path)\t\(.sha)"' "$TREE" > "$S/.list"
  grep -q '^index.html	' "$S/.list" || { log "GAGAL: index.html tidak ada di $SHA"; return 1; }
  while IFS="$(printf '\t')" read -r P H; do
    case "$P" in *..*|/*) log "GAGAL: path aneh $P"; return 1;; esac
    mkdir -p "$S/$(dirname "$P")"
    curl -fsS --retry 3 --max-time 1800 -A "$UA" "$RAW/$SHA/$P" -o "$S/$P" || { log "GAGAL unduh $P"; return 1; }
    [ "$(git_blob_sha "$S/$P")" = "$H" ] || { log "GAGAL: hash $P tidak cocok"; return 1; }
  done < "$S/.list"
  SZ=$(wc -c < "$S/index.html")
  [ "$SZ" -gt 100000 ] && grep -qi '<html' "$S/index.html" || { log "GAGAL: index.html tidak wajar ($SZ byte)"; return 1; }

  # berkas yang berbeda dari live
  CHG=""
  while IFS="$(printf '\t')" read -r P H; do
    if [ ! -f "$WEB/$P" ] || ! cmp -s "$S/$P" "$WEB/$P"; then CHG="$CHG $P"; fi
  done < "$S/.list"
  if [ -z "$CHG" ]; then log "commit ${SHA%"${SHA#???????}"}: isi sama dengan live, tidak ada yang dipasang"; return 0; fi

  # backup isi live sebelum diganti
  TS=$(date -u +%Y%m%d-%H%M%S)
  ( cd "$WEB" && tar -czf "$BK/live-$TS-sebelum-$(echo "$SHA" | cut -c1-7).tgz" index.html img 2>/dev/null ) || log "peringatan: backup tidak lengkap"
  ls -1t "$BK"/live-*.tgz 2>/dev/null | tail -n +11 | xargs -r rm -f

  OWN=$(stat -c %u:%g "$WEB/index.html")
  mkdir -p "$WEB/img"
  # gambar dulu, index.html paling akhir
  for P in $CHG; do [ "$P" = index.html ] && continue; inst "$S/$P" "$WEB/$P" "$OWN" || return 1; done
  case " $CHG " in *" index.html "*) inst "$S/index.html" "$WEB/index.html" "$OWN" || return 1;; esac
  [ "$(sha256sum < "$WEB/index.html")" = "$(sha256sum < "$S/index.html")" ] || { log "GAGAL: verifikasi akhir index.html"; return 1; }
  log "DEPLOY_OK $(echo "$SHA" | cut -c1-7):$CHG | index sha256 $(sha256sum "$WEB/index.html" | cut -c1-16)"
}

inst() { # sumber tujuan pemilik
  D=$(dirname "$2"); B=$(basename "$2"); T="$D/.$B.new"
  cp "$1" "$T" && chown "$3" "$T" && chmod 644 "$T" && mv -f "$T" "$2" || { rm -f "$T"; log "GAGAL pasang $2"; return 1; }
}

mkdir -p "$BK"; chmod 700 "$BK"
log "mulai: $REPO@$BRANCH tiap ${INTERVAL}s"
ETAG=""
while :; do
  HDR=$(mktemp)
  SHA=$(curl -sS --max-time 30 -A "$UA" -H "Accept: application/vnd.github.sha" ${ETAG:+-H "If-None-Match: $ETAG"} -D "$HDR" "$API/commits/$BRANCH" 2>/dev/null)
  CODE=$(head -1 "$HDR" | awk '{print $2}')
  NE=$(grep -i '^etag:' "$HDR" | cut -d' ' -f2- | tr -d '\r'); rm -f "$HDR"
  if [ "$CODE" = 200 ] && echo "$SHA" | grep -qE '^[0-9a-f]{40}$'; then
    ETAG="$NE"
    if [ "$SHA" != "$(cat "$STATE" 2>/dev/null)" ]; then
      if deploy "$SHA"; then echo "$SHA" > "$STATE"; else log "deploy $SHA gagal; dicoba lagi pada putaran berikut"; ETAG=""; fi
      rm -rf "$BK/.staging-$SHA"
    fi
  elif [ "$CODE" != 304 ]; then
    log "cek GitHub gagal (HTTP ${CODE:-?})"
  fi
  [ -n "${ONCE:-}" ] && break
  sleep "$INTERVAL"
done
