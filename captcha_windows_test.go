//go:build windows

package main

import (
	"net/url"
	"os"
	"testing"
)

func TestValidCaptchaToken(t *testing.T) {
	for token, want := range map[string]bool{
		"desafio:resposta": true,
		"desafio:":         false,
		"outro:resposta":   false,
		"desafioresposta":  false,
		"":                 false,
	} {
		if got := validCaptchaToken(token, "desafio"); got != want {
			t.Errorf("validCaptchaToken(%q) = %v, queria %v", token, got, want)
		}
	}
	if validCaptchaToken("x:y", "") {
		t.Error("sem desafio nenhum token deveria passar")
	}
}

// Abre a janela de verdade com uma página que imita o CAPTCHA do Proton: ela manda o
// token como objeto, igual à página real. Confere a ponte que transforma o objeto em
// texto, a validação do desafio e o fechamento sozinho. DGLB_JANELA=1 go test -run Verificacao.
func TestJanelaVerificacaoAoVivo(t *testing.T) {
	if os.Getenv("DGLB_JANELA") == "" {
		t.Skip("defina DGLB_JANELA=1 para abrir a janela de verificação de teste")
	}
	page := "data:text/html;charset=utf-8," + url.PathEscape(`<!doctype html><title>teste</title><p>verificando</p>
<script>
setTimeout(() => chrome.webview.postMessage({type: 'pm_height', height: 400}), 200);
setTimeout(() => chrome.webview.postMessage({type: 'pm_captcha', token: 'outro-desafio:x'}), 400);
setTimeout(() => chrome.webview.postMessage({type: 'pm_captcha', token: 'desafio-teste:resposta-ok'}), 700);
</script>`)

	token, err := runCaptchaWindowWithSource(page, "desafio-teste", func(source string) bool { return source == page })
	if err != nil {
		t.Fatalf("runCaptchaWindow: %v", err)
	}
	if token != "desafio-teste:resposta-ok" {
		t.Errorf("token = %q", token)
	}
}

func TestValidCaptchaURL(t *testing.T) {
 for raw, want := range map[string]bool{
  "https://vpn-api.proton.me/core/v4/captcha?Token=x": true,
  "http://vpn-api.proton.me/core/v4/captcha?Token=x": false,
  "https://vpn-api.proton.me.evil.invalid/core/v4/captcha?Token=x": false,
  "https://vpn-api.proton.me@evil.invalid/core/v4/captcha?Token=x": false,
  "https://vpn-api.proton.me:443/core/v4/captcha?Token=x": false,
  "https://vpn-api.proton.me/core/v4/captcha/other?Token=x": false,
  "https://vpn-api.proton.me/core/v4/captcha?Token=x#fragment": false,
  "https://vpn-api.proton.me/core/v4/captcha": false,
 } {
  if got := validCaptchaURL(raw); got != want { t.Errorf("%q = %v, queria %v", raw, got, want) }
 }
}

func TestCaptchaResultNeverOverwrites(t *testing.T) {
 path := t.TempDir() + "\\result.json"
 if err := os.WriteFile(path, []byte("preservar"), 0600); err != nil { t.Fatal(err) }
 if writeCaptchaResult(path, "x:y", nil) == 0 { t.Fatal("sobrescrita aceita") }
 if raw, err := os.ReadFile(path); err != nil || string(raw) != "preservar" { t.Fatalf("arquivo alterado: %q, %v", raw, err) }
}
