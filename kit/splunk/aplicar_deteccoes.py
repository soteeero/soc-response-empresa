"""Cria ou atualiza no Splunk ES as detecções de um arquivo JSON do projeto (ex.: deteccoes-identidade.json).

Grava sempre pelo caminho global /servicesNS/nobody/<app>/... (o caminho do usuário cria cópia pessoal,
que o agendador não usa) e depois acerta dono e compartilhamento (labadmin, global).
O token vem da variável de ambiente SPLUNK_TOKEN; nada é gravado em arquivo.

Uso:
    python splunk/aplicar_deteccoes.py splunk/deteccoes-identidade.json            # mostra o que faria
    python splunk/aplicar_deteccoes.py splunk/deteccoes-identidade.json --aplicar  # cria/atualiza
"""
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

API = os.environ.get("SPLUNK_API", "https://127.0.0.1:18089")
CTX = ssl._create_unverified_context()  # certificado autoassinado do laboratório


def chamar(metodo, caminho, dados=None):
    token = os.environ.get("SPLUNK_TOKEN")
    if not token:
        sys.exit("Defina a variável de ambiente SPLUNK_TOKEN.")
    corpo = urllib.parse.urlencode({**(dados or {}), "output_mode": "json"}).encode() if metodo == "POST" else None
    url = API + caminho + ("" if metodo == "POST" else "?output_mode=json")
    req = urllib.request.Request(url, data=corpo, method=metodo, headers={"Authorization": "Bearer " + token})
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=60) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as erro:
        return erro.code, {"erro": erro.read().decode(errors="replace")[:300]}


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    arquivo, aplicar = sys.argv[1], "--aplicar" in sys.argv
    d = json.load(open(arquivo, encoding="utf-8"))
    dono = d.get("dono", {})
    app = dono.get("app", "SplunkEnterpriseSecuritySuite")
    base = f"/servicesNS/nobody/{app}/saved/searches"
    for x in d["deteccoes"]:
        nome = x["name"]
        params = {k: v for k, v in x.items() if not k.startswith("_") and k != "name"}
        existe, _ = chamar("GET", f"{base}/{urllib.parse.quote(nome, safe='')}")
        acao = "atualizar" if existe == 200 else "criar"
        print(f"{acao}: {nome}")
        if not aplicar:
            continue
        if existe == 200:
            st, r = chamar("POST", f"{base}/{urllib.parse.quote(nome, safe='')}", params)
        else:
            st, r = chamar("POST", base, {"name": nome, **params})
        print(f"  gravação: {st} {r.get('erro', '')}")
        st, r = chamar("POST", f"{base}/{urllib.parse.quote(nome, safe='')}/acl",
                       {"owner": dono.get("owner", "labadmin"), "sharing": dono.get("sharing", "global")})
        print(f"  dono/compartilhamento: {st} {r.get('erro', '')}")
    if not aplicar:
        print("\n(prévia: rode de novo com --aplicar para gravar)")


if __name__ == "__main__":
    main()
