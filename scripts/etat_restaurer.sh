#!/usr/bin/env bash
# Restaure seen.json, stats.db, kev_cache.json et l'archive des rapports depuis la branche « data ».
# Sécurité : si la branche existe mais ne peut pas être lue, on s'arrête (code 1)
# plutôt que de repartir d'une base vide qui écraserait l'historique à la sauvegarde.
set -euo pipefail
BRANCHE="${ETAT_BRANCHE:-data}"
FICHIERS=(seen.json stats.db kev_cache.json ssvc_cache.json alertes_envoyees.json alertes_en_attente.json alertes_publiees.json metasploit_cache.json vuldb_seen.json derniere_veille.json journal.log patchstack_cache.json cve_list_state.json state/publications.json)
# L'archive des rapports est un dossier : la page sociale du jour relit ses trois fichiers.
DOSSIERS=(archive)

set +e
git ls-remote --exit-code --heads origin "$BRANCHE" >/dev/null 2>&1
rc=$?
set -e
case "$rc" in
  0) ;;
  2)
    echo "Branche '$BRANCHE' absente : premier run, on utilise les fichiers du dépôt s'il y en a."
    exit 0
    ;;
  *)
    echo "::error::Lecture de la branche '$BRANCHE' impossible (git ls-remote, code $rc) : arrêt pour ne pas écraser l'état."
    exit 1
    ;;
esac

git fetch --quiet --depth=1 origin "$BRANCHE"
for f in "${FICHIERS[@]}"; do
  if git cat-file -e "FETCH_HEAD:$f" 2>/dev/null; then
    mkdir -p "$(dirname "$f")"
    git cat-file blob "FETCH_HEAD:$f" > "$f"
    echo "Restauré : $f"
  fi
done

for d in "${DOSSIERS[@]}"; do
  git cat-file -e "FETCH_HEAD:$d" 2>/dev/null || continue
  rm -rf "$d"
  while IFS= read -r f; do
    mkdir -p "$(dirname "$f")"
    git cat-file blob "FETCH_HEAD:$f" > "$f"
  done < <(git ls-tree -r --name-only "FETCH_HEAD" "$d")
  echo "Restauré : $d/ ($(find "$d" -type f | wc -l) fichier(s))"
done
