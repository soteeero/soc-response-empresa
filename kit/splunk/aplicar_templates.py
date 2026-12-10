"""Cria no Mission Control (ES 8.8) os response templates de splunk/response-templates.json.

Um template que já existe com o mesmo nome é deixado como está, a não ser com --atualizar (a API
substitui a estrutura inteira num update, por POST em .../responsetemplates/<id>; PUT dá 405). Se o template
já foi usado numa investigation, o ES guarda a versão antiga com o id antigo e publica a nova com um id novo.
O token vem da variável de ambiente SPLUNK_TOKEN.

Uso:
    python splunk/aplicar_templates.py            # mostra o que faria
    python splunk/aplicar_templates.py --aplicar  # cria os que faltam
    python splunk/aplicar_templates.py --atualizar  # cria os que faltam e substitui os que já existem
"""
import json
import os
import ssl
import sys
from pathlib import Path
from urllib.request import Request, urlopen

API = os.environ.get("SPLUNK_API", "https://127.0.0.1:18089")
CAMINHO = "/servicesNS/nobody/missioncontrol/v1/responsetemplates"
CTX = ssl._create_unverified_context()   # certificado autoassinado do laboratório


def chamar(metodo, caminho, corpo=None):
    token = os.environ.get("SPLUNK_TOKEN") or sys.exit("Defina a variável de ambiente SPLUNK_TOKEN.")
    dados = json.dumps(corpo, ensure_ascii=False).encode("utf-8") if corpo is not None else None
    req = Request(API + caminho, data=dados, method=metodo,
                  headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    with urlopen(req, context=CTX, timeout=60) as r:
        return json.loads(r.read() or b"{}")


def main():
    atualizar = "--atualizar" in sys.argv
    aplicar = "--aplicar" in sys.argv or atualizar
    arquivo = Path(__file__).with_name("response-templates.json")
    templates = json.loads(arquivo.read_text(encoding="utf-8"))["templates"]
    existentes = {t["name"]: t for t in chamar("GET", CAMINHO + "?limit=100").get("items", [])}
    for t in templates:
        if t["name"] in existentes:
            ident = existentes[t["name"]]["id"]
            if not atualizar:
                print(f"já existe, mantido: {t['name']} ({ident})")
                continue
            r = chamar("POST", f"{CAMINHO}/{ident}", t)
            print(f"atualizado: {t['name']} ({ident}) versão {r.get('version', '?')}")
            continue
        tarefas = sum(len(f["tasks"]) for f in t["phases"])
        print(f"criar: {t['name']} ({len(t['phases'])} fases, {tarefas} tarefas, {t['template_status']})")
        if aplicar:
            r = chamar("POST", CAMINHO, t)
            print(f"  criado: {r.get('id')} {r.get('message', '')}")
    if not aplicar:
        print("\n(prévia: rode de novo com --aplicar para criar)")


if __name__ == "__main__":
    main()
