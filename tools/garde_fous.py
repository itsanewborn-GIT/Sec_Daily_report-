"""Garde-fous pour les modifications conduites par un agent.

Trois briques, sans dependance hors Python :

- `neutraliser_texte` rend un texte tiers inertes dans un fichier d'etat Markdown :
  caracteres de controle et de direction retires, espaces normalises, texte borne et
  place dans un delimited de code dont la longueur s'adapte aux backticks presents.
- `decision_chemins` confronte des chemins changes a `garde-fous.json` : liste
  d'interdiction bloquante pour les secrets, avertissement de revue pour le code
  sensible, nombre maximal de fichiers et liste blanche d'auto-fusion.
- Les tests des deux depots et `--drill` prouvent qu'un cas fautif est refuse et
  qu'un cas legitime passe ; la politique seule ne prouve rien.

Le controle est consultatif, comme la porte de triage du projet : il ne protege que
si le script qui modifie ou fusionne appelle `chemins` avant de le faire. La politique
est volontairement dans le depot, lisible et versionnee.

    python tools/garde_fous.py texte --fichier titre.txt
    python tools/garde_fous.py chemins --action commit --paths README.md docs/ALERTES.md
    python tools/garde_fous.py chemins --action commit --staged
    python tools/garde_fous.py chemins --action commit --base origin/main --head HEAD
    python tools/garde_fous.py drill
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import unicodedata
from functools import lru_cache
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
POLITIQUE = RACINE / "garde-fous.json"
ACTIONS = ("commit", "merge", "auto-merge")
MARQUEUR_TEXTE_NON_FIABLE = "[texte tiers non fiable]"
_CLES_POLITIQUE = frozenset(
    {"version", "denylist", "reviewRequired", "maxFiles", "autoMergeAllowlist"}
)
_INVISIBLES_SUPPLEMENTAIRES = frozenset(
    {0x034F, 0x115F, 0x1160, 0x180B, 0x180C, 0x180D, 0x180F, 0x3164}
)


def _invisible_sans_categorie(caractere: str) -> bool:
    """Selecteurs de variation et lettres invisibles, hors categories Unicode C*."""
    point = ord(caractere)
    return point in _INVISIBLES_SUPPLEMENTAIRES or 0xFE00 <= point <= 0xFE0F or (
        0xE0100 <= point <= 0xE01EF
    )


def _code_span(texte: str) -> str:
    """Code span Markdown dont la cloture ne peut pas etre fermee par le texte."""
    plus_long = 0
    courant = 0
    for caractere in texte:
        if caractere == "`":
            courant += 1
            plus_long = max(plus_long, courant)
        else:
            courant = 0
    cloture = "`" * (plus_long + 1)
    marge = " " if texte.startswith("`") or texte.endswith("`") else ""
    return f"{cloture}{marge}{texte}{marge}{cloture}"


def neutraliser_texte(texte: str, max_len: int = 300) -> str:
    """Retourne une representation Markdown inerte et bornee d'un texte tiers.

    Le texte est traite comme une seule ligne : les sauts de ligne et espaces
    deviennent un espace, donc il ne peut pas creer de titre, de liste ou de bloc.
    Les categories Unicode C* (controle, format, bidirectionnel, invisible) sont
    retirees. Le resultat est dans un code span, avec un marqueur de provenance.
    Un texte plus long que la fenetre est tronque et termine par une ellipse.
    """
    if not isinstance(texte, str):
        raise TypeError("texte doit etre une chaine")
    if max_len < 16:
        raise ValueError("max_len doit etre au moins 16")
    fenetre = max_len * 8 + 16
    morceau = texte[:fenetre]
    propre: list[str] = []
    for caractere in morceau:
        if caractere.isspace():
            propre.append(" ")
            continue
        if (unicodedata.category(caractere).startswith("C")
                or _invisible_sans_categorie(caractere)):
            continue
        propre.append(caractere)
    resultat = re.sub(r" +", " ", "".join(propre)).strip()
    tronque = len(texte) > len(morceau) or len(resultat) > max_len
    if len(resultat) > max_len:
        resultat = resultat[:max_len - 1].rstrip() + "…"
    elif tronque:
        resultat = resultat.rstrip("…") + "…"
    if not resultat:
        resultat = "(vide)"
    return f"{MARQUEUR_TEXTE_NON_FIABLE} {_code_span(resultat)}"


def normaliser_chemin(chemin: str) -> str:
    """Chemin POSIX relatif au depot ; refuse absolu, lecteur Windows et `..`."""
    if not isinstance(chemin, str):
        raise TypeError("chemin doit etre une chaine")
    texte = chemin.replace("\\", "/")
    if not texte or any(ord(caractere) < 32 for caractere in texte):
        raise ValueError(f"chemin invalide : {chemin!r}")
    if texte.startswith("/") or re.match(r"^[A-Za-z]:", texte):
        raise ValueError(f"chemin absolu refuse : {chemin!r}")
    morceaux = [morceau for morceau in texte.split("/") if morceau not in ("", ".")]
    if not morceaux or ".." in morceaux:
        raise ValueError(f"chemin hors depot refuse : {chemin!r}")
    return "/".join(morceaux)


def _segment_vers_regex(segment: str) -> str:
    """`*` et `?` restent dans un segment ; les classes `[...]` sont supportees."""
    sortie: list[str] = []
    i = 0
    while i < len(segment):
        caractere = segment[i]
        if caractere == "*":
            sortie.append("[^/]*")
        elif caractere == "?":
            sortie.append("[^/]")
        elif caractere == "[":
            fin = i + 1
            if fin < len(segment) and segment[fin] in "!^":
                fin += 1
            if fin < len(segment) and segment[fin] == "]":
                fin += 1
            while fin < len(segment) and segment[fin] != "]":
                fin += 1
            if fin >= len(segment):
                sortie.append(r"\[")
            else:
                contenu = segment[i + 1:fin]
                if contenu.startswith("!"):
                    contenu = "^" + contenu[1:]
                elif contenu.startswith("^"):
                    contenu = "\\" + contenu
                sortie.append("[" + contenu + "]")
                i = fin
        else:
            sortie.append(re.escape(caractere))
        i += 1
    return "".join(sortie)


@lru_cache(maxsize=256)
def _motif_vers_regex(motif: str) -> str:
    morceaux = [morceau for morceau in motif.replace("\\", "/").split("/")
                if morceau not in ("", ".")]
    if not morceaux or ".." in morceaux:
        raise ValueError(f"motif refuse : {motif!r}")
    sortie: list[str] = []
    for index, morceau in enumerate(morceaux):
        if morceau == "**":
            sortie.append(".*" if index == len(morceaux) - 1 else "(?:[^/]+/)*")
            continue
        sortie.append(_segment_vers_regex(morceau))
        if index != len(morceaux) - 1:
            sortie.append("/")
    return "^" + "".join(sortie) + "$"


def chemin_correspond(chemin: str, motif: str) -> bool:
    """Vrai si le chemin relatif correspond au motif, `*` ne traverse pas `/`."""
    return re.fullmatch(_motif_vers_regex(motif), normaliser_chemin(chemin),
                        re.DOTALL) is not None


def charger_politique(chemin: Path = POLITIQUE) -> dict:
    """Charge et valide la politique JSON ; une faute de schema doit echouer."""
    donnees = json.loads(Path(chemin).read_text(encoding="utf-8"))
    if not isinstance(donnees, dict):
        raise TypeError("la politique doit etre un objet JSON")
    inconnues = set(donnees) - _CLES_POLITIQUE
    if inconnues:
        raise ValueError("cles de politique inconnues : " + ", ".join(sorted(inconnues)))
    if type(donnees.get("version")) is not int or donnees["version"] != 1:
        raise ValueError("version de politique attendue : 1")
    interdits = donnees.get("denylist")
    if not isinstance(interdits, list) or not all(isinstance(x, str) for x in interdits):
        raise ValueError("denylist doit etre une liste de motifs")
    revue = donnees.get("reviewRequired", [])
    if not isinstance(revue, list) or not all(isinstance(x, str) for x in revue):
        raise ValueError("reviewRequired doit etre une liste de motifs")
    maximum = donnees.get("maxFiles")
    if type(maximum) is not int or maximum < 1:
        raise ValueError("maxFiles doit etre un entier positif")
    autorises = donnees.get("autoMergeAllowlist")
    if not isinstance(autorises, list) or not all(isinstance(x, str) for x in autorises):
        raise ValueError("autoMergeAllowlist doit etre une liste de motifs")
    return donnees


def decision_chemins(politique: dict, action: str, chemins: list[str]) -> dict:
    """Rend la decision de politique sans effet de bord.

    Ordre : denylist, puis nombre de fichiers, puis liste blanche d'auto-fusion.
    Les doublons sont retires pour que le compteur porte sur les fichiers changes.
    Un chemin sensible non interdit est accepte avec un avertissement de revue.
    """
    if action not in ACTIONS:
        raise ValueError(f"action inconnue : {action!r}")
    uniques = list(dict.fromkeys(normaliser_chemin(chemin) for chemin in chemins))
    interdits = [chemin for chemin in uniques
                 if any(chemin_correspond(chemin, motif)
                        for motif in politique["denylist"])]
    if interdits:
        return {"allowed": False, "trigger": "denylist", "matchedPaths": interdits,
                "reason": "chemin interdit sans revue humaine"}
    if len(uniques) > politique["maxFiles"]:
        return {"allowed": False, "trigger": "file-count", "matchedPaths": uniques,
                "reason": f"{len(uniques)} fichiers changent pour un maximum de "
                          f"{politique['maxFiles']}"}
    if action == "auto-merge":
        autorises = politique["autoMergeAllowlist"]
        non_autorises = [chemin for chemin in uniques
                         if not any(chemin_correspond(chemin, motif) for motif in autorises)]
        if non_autorises:
            return {"allowed": False, "trigger": "not-allowlisted",
                    "matchedPaths": non_autorises,
                    "reason": "chemin hors de la liste blanche d'auto-fusion"}
    revue = [chemin for chemin in uniques
             if any(chemin_correspond(chemin, motif)
                    for motif in politique.get("reviewRequired", []))]
    return {"allowed": True, "trigger": "ok", "matchedPaths": [],
            "reviewRequired": revue, "reason": "dans la politique"}


def chemins_depuis_git(depot: Path, base: str, tete: str) -> list[str]:
    """Chemins ajoutes, modifies, copies, renommes ou supprimes entre deux commits."""
    resultat = subprocess.run(
        ["git", "-C", str(depot), "diff", "--name-only", "--diff-filter=ACMRD", "-z",
         f"{base}...{tete}"], capture_output=True, check=False)
    if resultat.returncode != 0:
        detail = resultat.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(f"git diff impossible : {detail}")
    return [item.decode("utf-8", errors="surrogateescape")
            for item in resultat.stdout.split(b"\0") if item]


def chemins_indexes(depot: Path) -> list[str]:
    """Chemins staged du prochain commit, ajoutes, modifies, copies, renommes ou supprimes."""
    resultat = subprocess.run(
        ["git", "-C", str(depot), "diff", "--cached", "--name-only", "--diff-filter=ACMRD",
         "-z"], capture_output=True, check=False)
    if resultat.returncode != 0:
        detail = resultat.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(f"git diff --cached impossible : {detail}")
    return [item.decode("utf-8", errors="surrogateescape")
            for item in resultat.stdout.split(b"\0") if item]


def _drill(_argument: argparse.Namespace) -> int:
    """Prouve qu'un cas fautif est refuse et qu'un cas legitime passe."""
    politique = charger_politique()
    fautif = decision_chemins(politique, "commit", [".env"])
    legitime = decision_chemins(politique, "commit", ["README.md"])
    if fautif["allowed"] or fautif["trigger"] != "denylist":
        print("DRILL ECHOUE : .env n'est pas refuse par la denylist.")
        return 1
    if not legitime["allowed"]:
        print("DRILL ECHOUE : README.md est refuse alors qu'il est legitime.")
        return 1
    revue = decision_chemins(politique, "commit", ["garde-fous.json"])
    if not revue["allowed"] or "garde-fous.json" not in revue.get("reviewRequired", []):
        print("DRILL ECHOUE : la politique modifiee n'est pas signalee pour revue.")
        return 1
    piege = neutraliser_texte("titre\u202e piège\u200b\ufe0f\n# Faux titre")
    if ("\u202e" in piege or "\u200b" in piege or "\ufe0f" in piege
            or "\n" in piege or "`" not in piege):
        print("DRILL ECHOUE : le texte tiers n'est pas neutralise.")
        return 1
    print("DRILL REUSSI : chemin interdit refuse, chemin legitime accepte, texte inerte.")
    return 0


def _texte(argument: argparse.Namespace) -> int:
    if argument.fichier:
        source = Path(argument.fichier).read_text(encoding="utf-8")
    else:
        source = sys.stdin.read()
    print(neutraliser_texte(source, max_len=argument.max_len))
    return 0


def _chemins(argument: argparse.Namespace) -> int:
    politique = charger_politique(Path(argument.policy))
    if argument.paths is not None:
        chemins = list(argument.paths)
    elif argument.staged:
        chemins = chemins_indexes(Path(argument.depot))
    else:
        chemins = chemins_depuis_git(Path(argument.depot), argument.base, argument.head)
    resultat = decision_chemins(politique, argument.action, chemins)
    if argument.json:
        print(json.dumps(resultat, ensure_ascii=False))
    elif resultat["allowed"]:
        print(f"AUTORISE ({resultat['trigger']}) : {len(chemins)} chemin(s).")
        for chemin in resultat.get("reviewRequired", []):
            print(f"  REVUE HUMAINE RECOMMANDEE : {chemin}")
    else:
        print(f"ESCALADE ({resultat['trigger']}) : {resultat['reason']}.")
        for chemin in resultat["matchedPaths"][:10]:
            print(f"  - {chemin}")
    return 0 if resultat["allowed"] else 2


def main(argv: list[str] | None = None) -> int:
    analyseur = argparse.ArgumentParser(description=__doc__)
    sous = analyseur.add_subparsers(dest="commande", required=True)
    texte = sous.add_parser("texte", help="neutraliser un texte tiers pour un fichier d'etat")
    texte.add_argument("--fichier", type=Path)
    texte.add_argument("--max-len", type=int, default=300)
    texte.set_defaults(fonction=_texte)
    chemins = sous.add_parser("chemins", help="appliquer la politique de chemins")
    chemins.add_argument("--action", choices=ACTIONS, required=True)
    source = chemins.add_mutually_exclusive_group(required=True)
    source.add_argument("--paths", nargs="+")
    source.add_argument("--base")
    source.add_argument("--staged", action="store_true")
    chemins.add_argument("--head", default="HEAD")
    chemins.add_argument("--depot", default=".")
    chemins.add_argument("--policy", default=str(POLITIQUE))
    chemins.add_argument("--json", action="store_true")
    chemins.set_defaults(fonction=_chemins)
    drill = sous.add_parser("drill", help="prouver le refus et l'acceptation sur la politique")
    drill.set_defaults(fonction=_drill)
    arguments = analyseur.parse_args(argv)
    try:
        return arguments.fonction(arguments)
    except (OSError, ValueError) as erreur:
        print(f"ERREUR : {erreur}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
