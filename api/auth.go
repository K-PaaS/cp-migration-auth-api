package api

import (
	"bytes"
	"context"
	"cp-vault-api/config"
	"cp-vault-api/model"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	gocloak "github.com/Nerzal/gocloak/v13"
)

var keycloakClient *model.Keycloak

var (
	keycloakURL  string
	clientId     string
	clientSecret string
	realm        string
	hmacKey      string
	publicKey    string
	privateKey   string
)

func init() {

	keycloakURL = config.Env.KeycloakUrl
	clientId = config.Env.KeycloakCpClientId
	clientSecret = config.Env.KeycloakCpClientSecret
	realm = config.Env.KeycloakCpRealm
	hmacKey = config.Env.HmacKey
	publicKey = config.Env.PublicKey
	privateKey = config.Env.PrivateKey

	keycloakClient = newKeycloak()
}

func use(h http.HandlerFunc, middleware ...func(http.HandlerFunc) http.HandlerFunc) http.HandlerFunc {
	for _, m := range middleware {
		h = m(h)
	}

	return h
}

func newKeycloak() *model.Keycloak {
	keycloak := model.Keycloak{
		Gocloak:      *gocloak.NewClient(keycloakURL),
		ClientId:     clientId,
		ClientSecret: clientSecret,
		Realm:        realm,
	}

	keycloak.Gocloak.RestyClient().SetTLSClientConfig(&tls.Config{InsecureSkipVerify: true})

	return &keycloak
}

func keycloakAuth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		//keycloak := newKeycloak()

		ctx := context.Background()

		s := strings.SplitN(r.Header.Get("Authorization"), " ", 2)
		if len(s) == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, fmt.Errorf("not contain token"))
			return
		}
		rptResult, err := keycloakClient.Gocloak.RetrospectToken(ctx, s[1], keycloakClient.ClientId, keycloakClient.ClientSecret, keycloakClient.Realm)
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, err)
			fmt.Fprint(w, fmt.Errorf("not authorized"))
			return
		}
		if !*rptResult.Active {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, fmt.Errorf("not active token"))
			return
		}

		h.ServeHTTP(w, r)
	}
}

func generateAESKey() ([]byte, []byte, error) {
	key := make([]byte, 32) // AES-256
	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, nil, err
	}
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, nil, err
	}
	return key, iv, nil
}

func aesEncrypt(plainText, key, iv []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	padded := pkcs7Pad(plainText, block.BlockSize())
	ciphertext := make([]byte, len(padded))
	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext, padded)
	return ciphertext, nil
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	padText := bytes.Repeat([]byte{byte(padding)}, padding)
	return append(data, padText...)
}

// 암호화 구현
// 1. 현재 timestamp function 호출
// 2. 객체에 timestamp 추가.
// 3. 객체를 json string화 하여 hmac encode function
// 4. 객체에 hmac_data 추가.
// 5. aes 키 생성.
// 6. 객체를 aes encode funcion 호출
// 7. aes 키를 rsa encode funcion 호출
// 8. base64 encode function 호출
func encodePayload[T any](data T) (model.HybridPayload, error) {

	//1. 현재 timestamp function 호출
	currentTimestamp := currentTimestampFunc()

	//2. 객체에 timestamp 추가.
	dataWith := map[string]interface{}{
		"data":      data,
		"timestamp": currentTimestamp,
	}

	jsonBytes, err := json.Marshal(dataWith)
	if err != nil {
		return model.HybridPayload{}, errors.New("json parsing failed")
	}
	//3. 객체를 json string화 하여 hmac encode function 호출
	hmac_data := hmacEncode(jsonBytes)

	//4. 객체에 hmac_data 추가.
	dataWith = map[string]interface{}{
		"data":      data,
		"timestamp": currentTimestamp,
		"hmac_data": hmac_data,
	}

	jsonBytes, err = json.Marshal(dataWith)
	if err != nil {
		return model.HybridPayload{}, errors.New("json parsing failed")
	}

	//5. aes 키 생성.
	key, iv, err := generateAESKey()
	if err != nil {
		return model.HybridPayload{}, err
	}

	// 6. 객체를 aes encode funcion 호출
	encodedAesData, err := aesEncrypt(jsonBytes, key, iv)
	if err != nil {
		return model.HybridPayload{}, err
	}

	// 7. aes 키를 rsa encode funcion 호출
	encodedAesKey, err := rsaEncode(key)
	if err != nil {
		return model.HybridPayload{}, err
	}

	// 8. base64 encode function 호출
	payload := model.HybridPayload{
		EncryptedKey: base64.StdEncoding.EncodeToString(encodedAesKey),
		//IV:            iv,
		IV:            base64.StdEncoding.EncodeToString(iv),
		EncryptedData: base64.StdEncoding.EncodeToString(encodedAesData),
	}

	return payload, nil
}

func encodeCheck[T any](data T) (model.HybridPayload, error) {
	// encode 시 진행하는 function

	// 1. 현재 timestamp function 호출
	currentTimestamp := currentTimestampFunc()

	//2. 객체에 timestamp 추가.
	dataWith := map[string]interface{}{
		"data":      data,
		"timestamp": currentTimestamp,
	}

	jsonBytes, err := json.Marshal(dataWith)
	if err != nil {
		return model.HybridPayload{}, errors.New("json parsing failed")
	}
	// 3. 객체를 json string화 하여 hmac encode function
	hmac_data := hmacEncode(jsonBytes)

	//4. 객체에 hmac_data 추가.
	dataWith = map[string]interface{}{
		"data":      data,
		"timestamp": currentTimestamp,
		"hmac_data": hmac_data,
	}

	jsonBytes, err = json.Marshal(dataWith)
	if err != nil {
		return model.HybridPayload{}, errors.New("json parsing failed")
	}

	// 5. aes 키 생성.
	key, iv, err := generateAESKey()

	// 6. 객체를 aes encode funcion 호출
	encodedAesData, err := aesEncrypt(jsonBytes, key, iv)
	if err != nil {
		return model.HybridPayload{}, err
	}

	// 7. aes 키를 rsa encode funcion 호출
	encodedAesKey, err := rsaEncode(key)
	if err != nil {
		return model.HybridPayload{}, err
	}

	// 8. base64 encode function 호출
	payload := model.HybridPayload{
		EncryptedKey: base64.StdEncoding.EncodeToString(encodedAesKey),
		//IV:            iv,
		IV:            base64.StdEncoding.EncodeToString(iv),
		EncryptedData: base64.StdEncoding.EncodeToString(encodedAesData),
	}

	return payload, nil
}

func currentTimestamp() string {
	timestamp := strconv.FormatInt(time.Now().UTC().UnixMilli(), 10)
	return timestamp
}

func hmacEncode(json []byte) string {
	hmac256 := hmac.New(sha256.New, []byte(hmacKey))
	hmac256.Write([]byte(json))
	signature := hex.EncodeToString(hmac256.Sum(nil))

	return signature
}

func rsaEncode(json []byte) ([]byte, error) {
	spkiBlock, _ := pem.Decode([]byte(publicKey))
	var spkiKey *rsa.PublicKey
	pubInterface, err := x509.ParsePKIXPublicKey(spkiBlock.Bytes)
	if err != nil {
		return nil, err
	}
	spkiKey = pubInterface.(*rsa.PublicKey)
	encryptSignature, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, *&spkiKey, json, nil)
	if err != nil {
		fmt.Println(err)
		return nil, errors.New("don't encode rsa Data")
	}

	return encryptSignature, nil
}

func rsaDecode(json []byte) ([]byte, error) {
	spkiBlock, _ := pem.Decode([]byte(privateKey))
	var spkiKey *rsa.PrivateKey
	priInterface, err := x509.ParsePKCS8PrivateKey(spkiBlock.Bytes)
	if err != nil {
		return nil, err
	}
	spkiKey = priInterface.(*rsa.PrivateKey)
	decryptSignature, err := spkiKey.Decrypt(nil, json, &rsa.OAEPOptions{Hash: crypto.SHA256})
	if err != nil {
		fmt.Println(err)
		return nil, errors.New("don't decode rsa Data")
	}
	return decryptSignature, nil
}

func vaildTimestampCheck(originTimestamp string, currentTimestamp string) bool {
	current, err := strconv.Atoi(currentTimestamp)
	if err != nil {
		panic(err)
	}
	original, err := strconv.Atoi(originTimestamp)
	if err != nil {
		panic(err)
	}
	if (current - original) > 5*60*1000 {
		return false
	} else {
		return true
	}
}

func aesDecrypt(cipherText, key, iv []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(cipherText)%aes.BlockSize != 0 {
		return nil, errors.New("cipherText is not a multiple of the block size")
	}

	mode := cipher.NewCBCDecrypter(block, iv)
	plaintext := make([]byte, len(cipherText))
	mode.CryptBlocks(plaintext, cipherText)

	return pkcs7Unpad(plaintext)
}

func pkcs7Unpad(data []byte) ([]byte, error) {
	length := len(data)
	if length == 0 {
		return nil, errors.New("unpad: input is empty")
	}
	paddingLen := int(data[length-1])
	if paddingLen > length || paddingLen == 0 {
		return nil, errors.New("unpad: invalid padding")
	}
	for _, b := range data[length-paddingLen:] {
		if int(b) != paddingLen {
			return nil, errors.New("unpad: incorrect padding bytes")
		}
	}
	return data[:length-paddingLen], nil
}

// DI function variables for easier testing.
var (
	rsaDecodeFunc           = rsaDecode
	aesDecryptFunc          = aesDecrypt
	currentTimestampFunc    = currentTimestamp
	hmacEncodeFunc          = hmacEncode
	vaildTimestampCheckFunc = vaildTimestampCheck
)

// 복호화 구현
// 1. base64 decode function 호출
// 2. 키를 rsa decode funcion 호출
// 2. 객체를 aes decode funcion 호출
// 3. 객체를 hmac encode function 호출 하여 넘어온 hmac_data와 비교 분석
// 4. 객체의 timestamp를 확인하여 timestamp vaild function 호출
// 5. 이후 기능 수행(struct에 mapping이 불가능 하다면 잘못된 정보가 넘어왔다 생각하고 error 발생.)
func decodeCheck[T any](payload model.HybridPayload) (model.PayloadModelWithHMAC[T], error) {
	currentTimestamp := currentTimestampFunc()

	//1. base64 decode
	encodedAesData, err := base64.StdEncoding.DecodeString(payload.EncryptedData)
	if err != nil {
		return model.PayloadModelWithHMAC[T]{}, errors.New("base64 decode failed")
	}
	encodedAesKey, err := base64.StdEncoding.DecodeString(payload.EncryptedKey)
	if err != nil {
		return model.PayloadModelWithHMAC[T]{}, errors.New("base64 decode failed")
	}
	//iv := payload.IV
	iv, err := base64.StdEncoding.DecodeString(payload.IV)
	if err != nil {
		return model.PayloadModelWithHMAC[T]{}, errors.New("base64 decode failed")
	}

	// 2. 키를 rsa decode funcion 호출
	decodedAesKey, err := rsaDecodeFunc(encodedAesKey)
	if err != nil {
		return model.PayloadModelWithHMAC[T]{}, err
	}
	// 3. 객체를 aes decode funcion 호출
	decodedData, err := aesDecryptFunc(encodedAesData, decodedAesKey, []byte(iv))
	if err != nil {
		return model.PayloadModelWithHMAC[T]{}, err
	}

	var PayloadModelWithHMAC model.PayloadModelWithHMAC[T]

	json.Unmarshal(decodedData, &PayloadModelWithHMAC)
	hmac_data := PayloadModelWithHMAC.Hmac_data

	var payloadModelWithoutHMAC model.PayloadModelWithoutHMAC[T]
	json.Unmarshal(decodedData, &payloadModelWithoutHMAC)
	byt, err := json.Marshal(payloadModelWithoutHMAC)
	if err != nil {
		return model.PayloadModelWithHMAC[T]{}, errors.New("json parsing failed")
	}
	// 4. 객체를 hmac encode function 호출 하여 넘어온 hmac_data와 비교 분석
	if hmacEncodeFunc(byt) != hmac_data {
		return model.PayloadModelWithHMAC[T]{}, errors.New("integrity verification failed")
		//틀리므로 에러 발생 후 리턴
	}
	// 5. 객체의 timestamp를 확인하여 timestamp vaild function 호출
	if !vaildTimestampCheckFunc(payloadModelWithoutHMAC.Timestamp, currentTimestamp) {
		// 유효하지 않으므로 기한이 지난 요청이라 판단하고 에러 발생 후 리턴
		return model.PayloadModelWithHMAC[T]{}, errors.New("your request has expired")
	}

	return PayloadModelWithHMAC, nil
}

func decodePayload[T any](payload model.HybridPayload) (T, error) {
	currentTimestamp := currentTimestampFunc()

	//1. base64 decode
	encodedAesData, err := base64.StdEncoding.DecodeString(payload.EncryptedData)
	if err != nil {
		var t T
		return t, errors.New("base64 decode failed")
	}
	encodedAesKey, err := base64.StdEncoding.DecodeString(payload.EncryptedKey)
	if err != nil {
		var t T
		return t, errors.New("base64 decode failed")
	}
	//iv := payload.IV
	iv, err := base64.StdEncoding.DecodeString(payload.IV)
	if err != nil {
		var t T
		return t, errors.New("base64 decode failed")
	}

	// 2. 키를 rsa decode funcion 호출
	decodedAesKey, err := rsaDecodeFunc(encodedAesKey)
	if err != nil {
		var t T
		return t, err
	}

	// 3. 객체를 aes decode funcion 호출
	decodedData, err := aesDecryptFunc(encodedAesData, decodedAesKey, []byte(iv))
	if err != nil {
		var t T
		return t, err
	}
	var PayloadModelWithHMAC model.PayloadModelWithHMAC[T]

	json.Unmarshal(decodedData, &PayloadModelWithHMAC)
	hmac_data := PayloadModelWithHMAC.Hmac_data

	var payloadModelWithoutHMAC model.PayloadModelWithoutHMAC[T]
	json.Unmarshal(decodedData, &payloadModelWithoutHMAC)
	byt, err := json.Marshal(payloadModelWithoutHMAC)
	if err != nil {
		var t T
		return t, errors.New("json parsing failed")
	}
	// 4. 객체를 hmac encode function 호출 하여 넘어온 hmac_data와 비교 분석
	if hmacEncodeFunc(byt) != hmac_data {
		var t T
		return t, errors.New("integrity verification failed")
		//틀리므로 에러 발생 후 리턴
	}
	if !vaildTimestampCheckFunc(payloadModelWithoutHMAC.Timestamp, currentTimestamp) {
		// 유효하지 않으므로 기한이 지난 요청이라 판단하고 에러 발생 후 리턴
		var t T
		return t, errors.New("your request has expired")
	}

	return PayloadModelWithHMAC.Data, nil
}
