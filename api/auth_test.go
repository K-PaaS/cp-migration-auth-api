package api

import (
	"crypto/aes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"cp-vault-api/config"
	"cp-vault-api/model"
)

func TestPkcs7Unpad_Valid(t *testing.T) {
	blockSize := aes.BlockSize
	data := []byte("TEST")
	padded := pkcs7Pad(data, blockSize)
	unpadded, err := pkcs7Unpad(padded)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if string(unpadded) != "TEST" {
		t.Fatalf("unexpected unpadded data: %s", string(unpadded))
	}
}

func TestPkcs7Unpad_InvalidPaddingLength(t *testing.T) {
	// padding length larger than slice length
	data := []byte{1, 2, 3}
	data = append(data, byte(len(data)+1))
	if _, err := pkcs7Unpad(data); err == nil {
		t.Fatalf("expected error for invalid padding length")
	}
}

func TestPkcs7Unpad_IncorrectPaddingBytes(t *testing.T) {
	blockSize := aes.BlockSize
	data := []byte("DATA")
	padded := pkcs7Pad(data, blockSize)
	// corrupt last byte
	padded[len(padded)-1] = 0
	if _, err := pkcs7Unpad(padded); err == nil {
		t.Fatalf("expected error for incorrect padding bytes")
	}
}

func TestVaildTimestampCheck(t *testing.T) {
	now := strconv.FormatInt(10000, 10)
	// within 5 minutes
	oldOK := strconv.FormatInt(10000-4*60*1000, 10)
	if !vaildTimestampCheck(oldOK, now) {
		t.Fatalf("expected timestamp to be valid")
	}
	// beyond 5 minutes
	oldBad := strconv.FormatInt(10000-6*60*1000, 10)
	if vaildTimestampCheck(oldBad, now) {
		t.Fatalf("expected timestamp to be invalid")
	}
}

func TestHmacEncode_Deterministic(t *testing.T) {
	config.Env.HmacKey = "test-key"
	b := []byte("payload")
	v1 := hmacEncode(b)
	v2 := hmacEncode(b)
	if v1 == "" || v2 == "" || v1 != v2 {
		t.Fatalf("expected deterministic non-empty hmac, got %q and %q", v1, v2)
	}
}

func withDecodeTestHooks(t *testing.T) func() {
	oldRsa := rsaDecodeFunc
	oldAes := aesDecryptFunc
	oldNow := currentTimestampFunc
	oldHmac := hmacEncodeFunc
	oldValid := vaildTimestampCheckFunc

	return func() {
		rsaDecodeFunc = oldRsa
		aesDecryptFunc = oldAes
		currentTimestampFunc = oldNow
		hmacEncodeFunc = oldHmac
		vaildTimestampCheckFunc = oldValid
	}
}

func TestDecodePayload_Base64ErrorOnData(t *testing.T) {
	defer withDecodeTestHooks(t)()

	payload := model.HybridPayload{
		EncryptedData: "%%%not-base64%%%",
		EncryptedKey:  "",
		IV:            "",
	}
	_, err := decodePayload[struct{}](payload)
	if err == nil || err.Error() != "base64 decode failed" {
		t.Fatalf("expected base64 decode failed error, got %v", err)
	}
}

func TestDecodePayload_RsaDecodeError(t *testing.T) {
	defer withDecodeTestHooks(t)()

	encoded := base64.StdEncoding.EncodeToString([]byte("data"))
	payload := model.HybridPayload{
		EncryptedData: encoded,
		EncryptedKey:  encoded,
		IV:            encoded,
	}

	rsaDecodeFunc = func(b []byte) ([]byte, error) {
		return nil, errors.New("rsa fail")
	}
	aesDecryptFunc = func(cipherText, key, iv []byte) ([]byte, error) {
		return nil, errors.New("should not reach aesDecrypt")
	}
	currentTimestampFunc = func() string { return "0" }
	hmacEncodeFunc = func(b []byte) string { return "" }
	vaildTimestampCheckFunc = func(o, c string) bool { return true }

	_, err := decodePayload[struct{}](payload)
	if err == nil || err.Error() != "rsa fail" {
		t.Fatalf("expected rsa fail error, got %v", err)
	}
}

func TestDecodePayload_HmacMismatch(t *testing.T) {
	defer withDecodeTestHooks(t)()

	encoded := base64.StdEncoding.EncodeToString([]byte("data"))
	payload := model.HybridPayload{
		EncryptedData: encoded,
		EncryptedKey:  encoded,
		IV:            encoded,
	}

	// rsa just returns some key; aes returns JSON with mismatching HMAC
	rsaDecodeFunc = func(b []byte) ([]byte, error) { return []byte("key"), nil }

	type inner struct {
		Value string `json:"value"`
	}
	type payloadWithHMAC struct {
		Data      inner  `json:"data"`
		Timestamp string `json:"timestamp"`
		Hmac_data string `json:"hmac_data"`
	}

	decodedJSON, _ := json.Marshal(payloadWithHMAC{
		Data:      inner{Value: "x"},
		Timestamp: "0",
		Hmac_data: "bad-hmac",
	})

	aesDecryptFunc = func(cipherText, key, iv []byte) ([]byte, error) {
		return decodedJSON, nil
	}
	currentTimestampFunc = func() string { return "0" }
	// use real HMAC (key may be empty but still deterministic)
	hmacEncodeFunc = hmacEncode
	vaildTimestampCheckFunc = func(o, c string) bool { return true }

	_, err := decodePayload[inner](payload)
	if err == nil || err.Error() != "integrity verification failed" {
		t.Fatalf("expected integrity verification failed, got %v", err)
	}
}

func TestDecodePayload_Success(t *testing.T) {
	defer withDecodeTestHooks(t)()

	encoded := base64.StdEncoding.EncodeToString([]byte("data"))
	payload := model.HybridPayload{
		EncryptedData: encoded,
		EncryptedKey:  encoded,
		IV:            encoded,
	}

	rsaDecodeFunc = func(b []byte) ([]byte, error) { return []byte("key"), nil }

	type inner struct {
		Value string `json:"value"`
	}
	type payloadWithHMAC struct {
		Data      inner  `json:"data"`
		Timestamp string `json:"timestamp"`
		Hmac_data string `json:"hmac_data"`
	}

	currentTimestampFunc = func() string { return "1000" }
	vaildTimestampCheckFunc = func(o, c string) bool { return true }
	hmacEncodeFunc = func(b []byte) string { return "good-hmac" }

	decodedJSON, _ := json.Marshal(payloadWithHMAC{
		Data:      inner{Value: "ok"},
		Timestamp: "0",
		Hmac_data: "good-hmac",
	})

	aesDecryptFunc = func(cipherText, key, iv []byte) ([]byte, error) {
		return decodedJSON, nil
	}

	out, err := decodePayload[inner](payload)
	if err != nil {
		t.Fatalf("expected success, got error %v", err)
	}
	if out.Value != "ok" {
		t.Fatalf("expected value ok, got %+v", out)
	}
}

func TestDecodeCheck_Base64ErrorOnData(t *testing.T) {
	defer withDecodeTestHooks(t)()

	payload := model.HybridPayload{
		EncryptedData: "%%%not-base64%%%",
		EncryptedKey:  "",
		IV:            "",
	}
	_, err := decodeCheck[struct{}](payload)
	if err == nil || err.Error() != "base64 decode failed" {
		t.Fatalf("expected base64 decode failed error, got %v", err)
	}
}

func TestDecodeCheck_HmacMismatch(t *testing.T) {
	defer withDecodeTestHooks(t)()

	encoded := base64.StdEncoding.EncodeToString([]byte("data"))
	payload := model.HybridPayload{
		EncryptedData: encoded,
		EncryptedKey:  encoded,
		IV:            encoded,
	}

	// rsa just returns some key; aes returns JSON with mismatching HMAC
	rsaDecodeFunc = func(b []byte) ([]byte, error) { return []byte("key"), nil }

	type inner struct {
		Value string `json:"value"`
	}
	type payloadWithHMAC struct {
		Data      inner  `json:"data"`
		Timestamp string `json:"timestamp"`
		Hmac_data string `json:"hmac_data"`
	}

	decodedJSON, _ := json.Marshal(payloadWithHMAC{
		Data:      inner{Value: "x"},
		Timestamp: "0",
		Hmac_data: "bad-hmac",
	})

	aesDecryptFunc = func(cipherText, key, iv []byte) ([]byte, error) {
		return decodedJSON, nil
	}
	currentTimestampFunc = func() string { return "0" }
	// use real HMAC to detect mismatch
	hmacEncodeFunc = hmacEncode
	vaildTimestampCheckFunc = func(o, c string) bool { return true }

	_, err := decodeCheck[inner](payload)
	if err == nil || err.Error() != "integrity verification failed" {
		t.Fatalf("expected integrity verification failed, got %v", err)
	}
}

func TestDecodeCheck_Success(t *testing.T) {
	defer withDecodeTestHooks(t)()

	encoded := base64.StdEncoding.EncodeToString([]byte("data"))
	payload := model.HybridPayload{
		EncryptedData: encoded,
		EncryptedKey:  encoded,
		IV:            encoded,
	}

	rsaDecodeFunc = func(b []byte) ([]byte, error) { return []byte("key"), nil }

	type inner struct {
		Value string `json:"value"`
	}
	type payloadWithHMAC struct {
		Data      inner  `json:"data"`
		Timestamp string `json:"timestamp"`
		Hmac_data string `json:"hmac_data"`
	}

	currentTimestampFunc = func() string { return "1000" }
	vaildTimestampCheckFunc = func(o, c string) bool { return true }
	hmacEncodeFunc = func(b []byte) string { return "good-hmac" }

	decodedJSON, _ := json.Marshal(payloadWithHMAC{
		Data:      inner{Value: "ok"},
		Timestamp: "0",
		Hmac_data: "good-hmac",
	})

	aesDecryptFunc = func(cipherText, key, iv []byte) ([]byte, error) {
		return decodedJSON, nil
	}

	out, err := decodeCheck[inner](payload)
	if err != nil {
		t.Fatalf("expected success, got error %v", err)
	}
	if out.Data.Value != "ok" {
		t.Fatalf("expected value ok, got %+v", out)
	}
	if out.Hmac_data != "good-hmac" {
		t.Fatalf("expected hmac good-hmac, got %+v", out.Hmac_data)
	}
}

func TestAESEncryptDecrypt_RoundTrip(t *testing.T) {
	key, iv, err := generateAESKey()
	if err != nil {
		t.Fatalf("generateAESKey error: %v", err)
	}
	plain := []byte("hello world")
	cipherText, err := aesEncrypt(plain, key, iv)
	if err != nil {
		t.Fatalf("aesEncrypt error: %v", err)
	}
	decoded, err := aesDecrypt(cipherText, key, iv)
	if err != nil {
		t.Fatalf("aesDecrypt error: %v", err)
	}
	if string(decoded) != string(plain) {
		t.Fatalf("expected %q, got %q", string(plain), string(decoded))
	}
}

func TestCurrentTimestamp_Numeric(t *testing.T) {
	ts := currentTimestamp()
	if ts == "" {
		t.Fatal("expected non-empty timestamp")
	}
	if _, err := strconv.ParseInt(ts, 10, 64); err != nil {
		t.Fatalf("expected numeric timestamp, got %q (%v)", ts, err)
	}
}

func TestRSAEncodeDecode_Success(t *testing.T) {
	// generate RSA key pair
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey error: %v", err)
	}

	// private key as PKCS8 for rsaDecode
	privBytes, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey error: %v", err)
	}
	pemPriv := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privBytes})
	privateKey = string(pemPriv)
	config.Env.PrivateKey = privateKey

	// public key as PKIX for rsaEncode
	pubBytes, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey error: %v", err)
	}
	pemPub := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes})
	publicKey = string(pemPub)

	plain := []byte("secret data")
	enc, err := rsaEncode(plain)
	if err != nil {
		t.Fatalf("rsaEncode error: %v", err)
	}

	dec, err := rsaDecode(enc)
	if err != nil {
		t.Fatalf("rsaDecode error: %v", err)
	}
	if string(dec) != string(plain) {
		t.Fatalf("expected %q, got %q", string(plain), string(dec))
	}
}

func TestRSADecode_InvalidCipher(t *testing.T) {
	// prepare a valid private key but invalid cipherText to hit error path
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey error: %v", err)
	}
	privBytes, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey error: %v", err)
	}
	pemPriv := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privBytes})
	privateKey = string(pemPriv)
	config.Env.PrivateKey = privateKey

	_, err = rsaDecode([]byte("not-a-valid-ciphertext"))
	if err == nil {
		t.Fatalf("expected error from rsaDecode with invalid ciphertext, got nil")
	}
}

func TestUseWrapsMiddlewares(t *testing.T) {
	called := []string{}

	base := func(w http.ResponseWriter, r *http.Request) {
		called = append(called, "handler")
	}

	m1 := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			called = append(called, "m1")
			next(w, r)
		}
	}

	m2 := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			called = append(called, "m2")
			next(w, r)
		}
	}

	wrapped := use(base, m1, m2)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rr := httptest.NewRecorder()
	wrapped(rr, req)

	if len(called) != 3 {
		t.Fatalf("expected 3 calls, got %d (%v)", len(called), called)
	}
	if called[2] != "handler" {
		t.Fatalf("expected handler to run last, got order %v", called)
	}
	hasM1 := false
	hasM2 := false
	for _, c := range called[:2] {
		if c == "m1" {
			hasM1 = true
		}
		if c == "m2" {
			hasM2 = true
		}
	}
	if !hasM1 || !hasM2 {
		t.Fatalf("expected both m1 and m2 to run before handler, got %v", called)
	}
}

func TestKeycloakAuth_NoToken(t *testing.T) {
	called := false
	handler := keycloakAuth(func(w http.ResponseWriter, r *http.Request) {
		called = true
	})

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	// no Authorization header set -> len(s) == 1 path
	rr := httptest.NewRecorder()

	handler(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, rr.Code)
	}
	if called {
		t.Fatalf("handler should not be called when token is missing")
	}
}

func TestEncodePayload_Success(t *testing.T) {
	defer withDecodeTestHooks(t)()

	// prepare RSA public key for rsaEncode
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey error: %v", err)
	}
	pubBytes, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey error: %v", err)
	}
	pemPub := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes})
	publicKey = string(pemPub)

	config.Env.HmacKey = "encode-hmac-key"
	currentTimestampFunc = func() string { return "12345" }

	type inner struct {
		Value string `json:"value"`
	}
	payload, err := encodePayload(inner{Value: "ok"})
	if err != nil {
		t.Fatalf("encodePayload error: %v", err)
	}
	if payload.EncryptedData == "" || payload.EncryptedKey == "" || payload.IV == "" {
		t.Fatalf("expected non-empty payload fields, got %+v", payload)
	}
}

func TestDecodePayload_Expired(t *testing.T) {
	defer withDecodeTestHooks(t)()

	encoded := base64.StdEncoding.EncodeToString([]byte("data"))
	payload := model.HybridPayload{
		EncryptedData: encoded,
		EncryptedKey:  encoded,
		IV:            encoded,
	}

	rsaDecodeFunc = func(b []byte) ([]byte, error) { return []byte("key"), nil }

	type inner struct {
		Value string `json:"value"`
	}
	type payloadWithHMAC struct {
		Data      inner  `json:"data"`
		Timestamp string `json:"timestamp"`
		Hmac_data string `json:"hmac_data"`
	}

	decodedJSON, _ := json.Marshal(payloadWithHMAC{
		Data:      inner{Value: "ok"},
		Timestamp: "0",
		Hmac_data: "good-hmac",
	})

	aesDecryptFunc = func(cipherText, key, iv []byte) ([]byte, error) {
		return decodedJSON, nil
	}
	currentTimestampFunc = func() string { return "1000" }
	hmacEncodeFunc = func(b []byte) string { return "good-hmac" }
	vaildTimestampCheckFunc = func(o, c string) bool { return false }

	_, err := decodePayload[inner](payload)
	if err == nil || err.Error() != "your request has expired" {
		t.Fatalf("expected your request has expired error, got %v", err)
	}
}

func TestDecodeCheck_Expired(t *testing.T) {
	defer withDecodeTestHooks(t)()

	encoded := base64.StdEncoding.EncodeToString([]byte("data"))
	payload := model.HybridPayload{
		EncryptedData: encoded,
		EncryptedKey:  encoded,
		IV:            encoded,
	}

	rsaDecodeFunc = func(b []byte) ([]byte, error) { return []byte("key"), nil }

	type inner struct {
		Value string `json:"value"`
	}
	type payloadWithHMAC struct {
		Data      inner  `json:"data"`
		Timestamp string `json:"timestamp"`
		Hmac_data string `json:"hmac_data"`
	}

	decodedJSON, _ := json.Marshal(payloadWithHMAC{
		Data:      inner{Value: "ok"},
		Timestamp: "0",
		Hmac_data: "good-hmac",
	})

	aesDecryptFunc = func(cipherText, key, iv []byte) ([]byte, error) {
		return decodedJSON, nil
	}
	currentTimestampFunc = func() string { return "1000" }
	hmacEncodeFunc = func(b []byte) string { return "good-hmac" }
	vaildTimestampCheckFunc = func(o, c string) bool { return false }

	_, err := decodeCheck[inner](payload)
	if err == nil || err.Error() != "your request has expired" {
		t.Fatalf("expected your request has expired error, got %v", err)
	}
}
