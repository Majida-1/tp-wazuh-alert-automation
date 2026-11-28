"""Récepteur de webhook local pour les tests : affiche le JSON reçu."""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class WebhookHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        print("\n[WEBHOOK REÇU]")
        try:
            print(json.dumps(json.loads(body), indent=2, ensure_ascii=False))
        except json.JSONDecodeError:
            print(body)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):  # silence les logs HTTP par défaut
        pass


if __name__ == "__main__":
    print("En attente de webhook sur http://localhost:8080 ...")
    # 127.0.0.1 : n'écoute que sur la machine locale
    HTTPServer(("127.0.0.1", 8080), WebhookHandler).serve_forever()
