package api

import (
	action "cp-vault-api/action"
	"cp-vault-api/model"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"time"

	"czechia.dev/probes"
	"github.com/gorilla/handlers"
	"github.com/gorilla/mux"

	echoSwagger "github.com/swaggo/http-swagger"
)

const alive = true
const mainKV = "secret/"

func isAlive() error {
	if alive {
		return nil
	}
	return errors.New("application is not alive")
}

func ProcessREST() {
	// Start liveness and readiness probes
	go probes.StartProbes(isAlive)

	// Create HTTP handler
	r := NewHandler()

	allowedOrigins := handlers.AllowedOrigins([]string{"*"})
	allowedMethods := handlers.AllowedMethods([]string{"GET", "POST", "PUT", "DELETE", "OPTIONS"})
	allowedHeaders := handlers.AllowedHeaders([]string{"authorization", "content-type", "ulang"})

	corsHeader := handlers.CORS(allowedOrigins, allowedMethods, allowedHeaders)

	server := &http.Server{
		Addr:         ":8911",
		Handler:      corsHeader(r),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	// Start HTTP server
	if err := server.ListenAndServe(); err != nil {
		fmt.Println("Listen error :: ", err)
	}
}

func NewHandler() http.Handler {
	r := mux.NewRouter()

	r.HandleFunc("/v1/vault/{basePath}/{userGuid}/{configName}", use(getSecret, keycloakAuth)).Methods("GET")
	r.HandleFunc("/v1/vault/{basePath}/{userGuid}", use(getSecretList, keycloakAuth)).Methods("GET")
	r.HandleFunc("/v1/vault", use(createSecret, keycloakAuth)).Methods("POST")
	r.HandleFunc("/v1/vault/{basePath}/{userGuid}/{configName}", use(updateSecret, keycloakAuth)).Methods("PUT")
	r.HandleFunc("/v1/vault/{basePath}/{userGuid}/{configName}", use(deleteSecret, keycloakAuth)).Methods("DELETE")

	// Register probes endpoints
	r.HandleFunc("/actuator/health/liveness", probeRoute(probes.Liveness)).Methods("GET")
	r.HandleFunc("/actuator/health/readiness", probeRoute(probes.Readiness)).Methods("GET")

	// Swagger
	r.PathPrefix("/swagger").Handler(echoSwagger.WrapHandler).Methods("GET")

	// encode, decode test (parameter 생성 및 decode 시 주석해제)
	r.HandleFunc("/v1/vault/encode", encodeTest).Methods("GET")
	r.HandleFunc("/v1/vault/decode", decodeTest).Methods("GET")

	return r
}

func encodeTest(wr http.ResponseWriter, r *http.Request) {
	//var payload model.StorageConfig
	//var payload model.VaultStorageConfig
	var payload map[string]interface{}
	_ = json.NewDecoder(r.Body).Decode(&payload)

	//resultPayload, err := encodePayload(payload)
	resultPayload, err := encodeCheck(payload)
	jsonBytes, err := json.Marshal(resultPayload)
	if err == nil {
		wr.WriteHeader(http.StatusOK)
		wr.Write(jsonBytes)
	} else {
		wr.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(wr, err)
	}
}

func decodeTest(wr http.ResponseWriter, r *http.Request) {
	//var data map[string]interface{}

	//_ = json.NewDecoder(r.Body).Decode(&data)

	var data model.HybridPayload
	_ = json.NewDecoder(r.Body).Decode(&data)

	//var payloadDecode model.PayloadModelWithHMAC[model.VaultStorageConfig]
	//var payloadDecode model.PayloadModelWithHMAC[model.storageConfig]
	//var payloadDecode model.PayloadModelWithHMAC[map[string]interface{}]
	var payloadDecode model.PayloadModelWithHMAC[[]map[string]interface{}]
	//[]map[string]interface{}
	//payloadDecode, err := decodeCheck[model.VaultStorageConfig](data)
	payloadDecode, err := decodeCheck[[]map[string]interface{}](data)

	if err != nil {
		wr.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(wr, err)
		return
	}
	resultString, err := json.Marshal(payloadDecode)
	if err == nil {
		wr.WriteHeader(http.StatusOK)
		wr.Write(resultString)
	} else {
		wr.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(wr, err)
	}
}

func probeRoute(p *probes.Probe) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if p.IsUp() {
			w.WriteHeader(http.StatusOK)
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}
}

func commonHeader(wr *http.ResponseWriter) *http.ResponseWriter {
	return wr
}

// @Summary write to vault
// @Description write the object in the vault.
// @Description Example request body before encoding :
// @Description {
// @Description    "basePath": "storage",
// @Description    "userAccount": "3a141ec8-a1f0-4091-aa8f-401aace2d978",
// @Description    "configName": "SKT",
// @Description    "content": {
// @Description        "storageType": "s3",
// @Description        "endpoint": "https://api.endpoint.com",
// @Description        "accessKeyId": "accessKeyId",
// @Description        "secretAccessKey": "secretAccessKey"
// @Description    }
// @Description }
// @Tags Vault
// @Accept json
// @Produce json
// @Param payload body model.HybridPayload true "encode base64 model.VaultStorageConfig" SchemaExample({"key":"iCJcdWA198EF1uuzePq8M+Onsx8/4KJ9Mm9YDY+j+KUSxV+/4YyRkeDiuVAyRHkU8UUTyXS/zRhb2t8gUMKJiJaReLFgVyrweVMxRLk2Jx1yshNQ++Y/Cq4+Jvvk9lqsqpbmcoP2VrQoP4C4vymWQ+jwaV/vkJfUK0j6l6LlZenL8PmSzbhzO8kFVaS69TULu4IKbAK9YBeFN/QFhR84/St2fkd5RO8drgN0nPjieVlePc1N9mQewxkPQFXEsDAS3ws3xiBrw7YpHMn7mAk2VZ5y4F3vuEbGL7dIgWbG5UqGXdFGpyUnD91b7Tq+oMCrYhFIquOOIi3eqXirgmdZqOpmdBjDpM97t3oLKpCJDKTU9ceQSAVRSfP4HAN2LSbHTj/n4IZsVzpfcgTuXq0jHIRfrM3VPWnkidpI0v5cWMpJwAGvWcYmR7mwKCeSTJJ5/iE+0usbc/BaUQxFberLf2+QgIsNaR9V9iVnswwMQ0KVGGitsrEuCiTPv5Nlhi/WK8qvw42sFt098EPToWJ7/yHYAEEwt5Wr+4mAh3rNiLFfFB85JWM4ScrHyufHcHU4weqb/Bg5MD2ctO5fL7sp0vSOLSS3ziBpganU8Wzj7rLbaMrJbrhyZuhm6d7XdH/TvROFbTKO5bXHxwOJ77k/AF69c3i3JH6DmmTxH1Kff4w=","iv":"8m8VfEeiyyBf6PTHdcKFVw==","data":"7B/LVElTJlN5YYnYyYaeht9WKr/vZftXx/O65HI/Uqn+02kxkYHKgLdRWJiyo0SQFapqgWKltuOW6Qce/vxOdJeG6yCqqI/UUF254o+YgAeDuI2nh7egDTJZhxN3RuTGJXOwIX54ykWK30AajAJWcTaC6cgGmc418EUauLu2mLXQf0i0s5cou/lZDtmjn0ZqQ35LNvB6BoMcfwSg4TVtW87kqELnAtbErfF22Cx9L1xfyyR7xcbMzrHXejBNGnKehnXGHd1YnH7DC+oOppjYloJ577+d/bcYZiYWmZOWhlOqcgg2rHg8rGgDKuPhyd5LVaydQ+HTOI+1Z7AetZ9szO/xfdUm46HCq6NjjTARD6CjLIUb+9aX1o9XUi7o6Fd1o6d8ATlEO1wRH6KdXK9QBhbyEgw4HL1IryChWK3ETvq9OS77yEo0sNpHLFijK/W+hV93oqaB7DniIFn21IzgxQ=="})
// @Success 200 {object} model.VaultSwaggerModel
// @Failure 404 {object} string
// @Failure 500 {object} string
// @Router /v1/vault [post]
func createSecret(wr http.ResponseWriter, r *http.Request) {
	commonHeader(&wr)

	var payload model.HybridPayload
	_ = json.NewDecoder(r.Body).Decode(&payload)
	vaultStorageConfig, err := decodePayload[model.VaultStorageConfig](payload)
	_ = json.NewDecoder(r.Body).Decode(&vaultStorageConfig)

	if err != nil {
		wr.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(wr, err)
		return
	}

	leasePath := mainKV + "data/" + vaultStorageConfig.BasePath + "/" + vaultStorageConfig.UserAccount + "/" + vaultStorageConfig.ConfigName

	data := map[string]interface{}{
		"data": vaultStorageConfig.StorageConfig,
	}

	// 이미 생성되었는지 체크
	_, err = action.DoVault(leasePath, "read", nil)
	if err == nil {
		// read 시 에러 발생하지 않음(이미 데이터가 존재함) -> 값이 있음으로 간주
		wr.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(wr, errors.New("data already exists"))
		return
	}

	result, err := action.DoVault(leasePath, "write", data)
	resultjson, _ := json.Marshal(result)
	wr.Header().Add("Content-type", "application/json")

	if err == nil {
		wr.WriteHeader(http.StatusOK)
		wr.Write(resultjson)
	} else if err.Error() == "secret is nil" {
		wr.WriteHeader(http.StatusNotFound)
		fmt.Fprint(wr, err)
	} else {
		wr.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(wr, errors.New("an unknown error occurred"))
	}
}

// @Summary update to vault
// @Description update the object in the vault.
// @Description Example request body before encoding :
// @Description {
// @Description    "storageType": "s3",
// @Description    "endpoint": "https://api.endpoint.com",
// @Description    "accessKeyId": "accessKeyId",
// @Description    "secretAccessKey": "secretAccessKey"
// @Description }
// @Tags Vault
// @Accept json
// @Produce json
// @Param basePath path string true "vault basePath"
// @Param userGuid path string true "vault middlePath"
// @Param configName path string true "vault lastPath"
// @Param payload body model.HybridPayload true "encode base64 model.StorageConfig" SchemaExample({"key":"iCJcdWA198EF1uuzePq8M+Onsx8/4KJ9Mm9YDY+j+KUSxV+/4YyRkeDiuVAyRHkU8UUTyXS/zRhb2t8gUMKJiJaReLFgVyrweVMxRLk2Jx1yshNQ++Y/Cq4+Jvvk9lqsqpbmcoP2VrQoP4C4vymWQ+jwaV/vkJfUK0j6l6LlZenL8PmSzbhzO8kFVaS69TULu4IKbAK9YBeFN/QFhR84/St2fkd5RO8drgN0nPjieVlePc1N9mQewxkPQFXEsDAS3ws3xiBrw7YpHMn7mAk2VZ5y4F3vuEbGL7dIgWbG5UqGXdFGpyUnD91b7Tq+oMCrYhFIquOOIi3eqXirgmdZqOpmdBjDpM97t3oLKpCJDKTU9ceQSAVRSfP4HAN2LSbHTj/n4IZsVzpfcgTuXq0jHIRfrM3VPWnkidpI0v5cWMpJwAGvWcYmR7mwKCeSTJJ5/iE+0usbc/BaUQxFberLf2+QgIsNaR9V9iVnswwMQ0KVGGitsrEuCiTPv5Nlhi/WK8qvw42sFt098EPToWJ7/yHYAEEwt5Wr+4mAh3rNiLFfFB85JWM4ScrHyufHcHU4weqb/Bg5MD2ctO5fL7sp0vSOLSS3ziBpganU8Wzj7rLbaMrJbrhyZuhm6d7XdH/TvROFbTKO5bXHxwOJ77k/AF69c3i3JH6DmmTxH1Kff4w=","iv":"8m8VfEeiyyBf6PTHdcKFVw==","data":"7B/LVElTJlN5YYnYyYaeht9WKr/vZftXx/O65HI/Uqn+02kxkYHKgLdRWJiyo0SQFapqgWKltuOW6Qce/vxOdJeG6yCqqI/UUF254o+YgAeDuI2nh7egDTJZhxN3RuTGJXOwIX54ykWK30AajAJWcTaC6cgGmc418EUauLu2mLXQf0i0s5cou/lZDtmjn0ZqQ35LNvB6BoMcfwSg4TVtW87kqELnAtbErfF22Cx9L1xfyyR7xcbMzrHXejBNGnKehnXGHd1YnH7DC+oOppjYloJ577+d/bcYZiYWmZOWhlOqcgg2rHg8rGgDKuPhyd5LVaydQ+HTOI+1Z7AetZ9szO/xfdUm46HCq6NjjTARD6CjLIUb+9aX1o9XUi7o6Fd1o6d8ATlEO1wRH6KdXK9QBhbyEgw4HL1IryChWK3ETvq9OS77yEo0sNpHLFijK/W+hV93oqaB7DniIFn21IzgxQ=="})
// @Success 200 {object} model.VaultSwaggerModel
// @Failure 404 {object} string
// @Failure 500 {object} string
// @Router /v1/vault/{basePath}/{userGuid}/{configName} [put]
func updateSecret(wr http.ResponseWriter, r *http.Request) {
	commonHeader(&wr)

	vars := mux.Vars(r)
	basePath := vars["basePath"]
	userGuid := vars["userGuid"]
	configName := vars["configName"]

	var payload model.HybridPayload
	_ = json.NewDecoder(r.Body).Decode(&payload)
	storageConfig, err := decodePayload[model.StorageConfig](payload)
	if err != nil {
		wr.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(wr, err)
		return
	}

	_ = json.NewDecoder(r.Body).Decode(&storageConfig)

	leasePath := mainKV + "data/" + basePath + "/" + userGuid + "/" + configName

	data := map[string]interface{}{
		"data": storageConfig,
	}

	// 이미 생성되었는지 체크
	_, err = action.DoVault(leasePath, "read", nil)
	if err != nil {
		// read 시 에러 발생(데이터가 존재하지 않거나 Read 실패) -> 값이 없음으로 간주
		wr.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(wr, errors.New("no data found to modify"))
		return
	}

	result, err := action.DoVault(leasePath, "update", data)
	resultjson, _ := json.Marshal(result)
	wr.Header().Add("Content-type", "application/json")

	if err == nil {
		wr.WriteHeader(http.StatusOK)
		wr.Write(resultjson)
	} else if err.Error() == "secret is nil" {
		wr.WriteHeader(http.StatusNotFound)
		fmt.Fprint(wr, err)
	} else {
		wr.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(wr, errors.New("an unknown error occurred"))
	}
}

// @Summary secret list read vault
// @Description Read the values stored in the vault.
// @Description Example response body after decoded :
// @Description {
// @Description	"data": [{
// @Description		"data": {
// @Description			"accessKeyId": "accessKeyId",
// @Description			"endpoint": "https://api.endpoint.com",
// @Description			"secretAccessKey": "secretAccessKey",
// @Description			"storageType": "s3"
// @Description		},
// @Description		"metadata": {
// @Description			"created_time": "2025-04-15T08:24:56.85346472Z",
// @Description			"custom_metadata": null,
// @Description			"deletion_time": "",
// @Description			"destroyed": false,
// @Description			"version": 1
// @Description	 		}
// @Description		}],
// @Description		"timestamp": "1744706255306",
// @Description		"hmac_data": "5568ca1fcd26f32c742296ff894dab8f93d7b34bb39a2dbfa6f546778cc9b200"
// @Description	}
// @Tags Vault
// @Param basePath path string true "vault basePath"
// @Param userGuid path string true "vault middlePath"
// @Param detail query      string false "list with detail"
// @Success 200 {object} []byte
// @Success 200 {object} []model.HybridPayload
// @Failure 404 {object} string
// @Failure 500 {object} string
// @Router /v1/vault/{basePath}/{userGuid} [get]
func getSecretList(wr http.ResponseWriter, r *http.Request) {
	commonHeader(&wr)

	vars := mux.Vars(r)
	basePath := vars["basePath"]
	userGuid := vars["userGuid"]
	detail := r.URL.Query().Get("detail")

	leasePath := mainKV + "metadata/" + basePath + "/" + userGuid + "/"

	result, err := action.DoVault(leasePath, "list", nil)

	if err != nil && err.Error() == "secret is nil" {
		emptyList := make([]map[string]interface{}, 0)

		resultEncrypted, encodeErr := encodePayload(emptyList)
		if encodeErr != nil {
			wr.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(wr, encodeErr)
			return
		}

		resultjson, _ := json.Marshal(resultEncrypted)

		wr.Header().Add("Content-type", "application/json")
		wr.WriteHeader(http.StatusOK)
		wr.Write(resultjson)
		return
	}

	var resultjson []byte
	if detail == "true" && err == nil {
		// Details에 대한 read 구현.
		keys, ok := result["keys"].([]interface{})
		if !ok {
			wr.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(wr, err)
		} else {
			listDetails := make([]map[string]interface{}, 0)
			errorss := make([]error, 0)

			for _, configName := range keys {
				leasePath = mainKV + "data/" + basePath + "/" + userGuid + "/" + configName.(string)
				detail, errd := action.DoVault(leasePath, "read", nil)
				detail["name"] = configName
				listDetails = append(listDetails, detail)
				if errd != nil {
					errorss = append(errorss, errd)
				}
			}
			if len(errorss) != 0 {
				err = errors.New("application is not alive")
			} else {
				result, err := encodePayload(listDetails)
				if err != nil {
					wr.WriteHeader(http.StatusInternalServerError)
					fmt.Fprint(wr, err)
					return
				}
				resultjson, _ = json.Marshal(result)
			}
		}
	} else {
		resultjson, _ = json.Marshal(result)
	}

	wr.Header().Add("Content-type", "application/json")
	if err == nil {
		wr.WriteHeader(http.StatusOK)
		wr.Write(resultjson)
	} else if err.Error() == "secret is nil" {
		wr.WriteHeader(http.StatusNotFound)
		fmt.Fprint(wr, err)
	} else {
		wr.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(wr, errors.New("an unknown error occurred"))
	}
}

// @Summary secret read vault
// @Description Read the value stored in the vault.
// @Description Example response body after decoded :
// @Description {
// @Description	"data": {
// @Description		"data": {
// @Description			"accessKeyId": "accessKeyId",
// @Description			"endpoint": "https://api.endpoint.com",
// @Description			"secretAccessKey": "secretAccessKey",
// @Description			"storageType": "s3"
// @Description		},
// @Description		"metadata": {
// @Description			"created_time": "2025-04-15T08:24:56.85346472Z",
// @Description			"custom_metadata": null,
// @Description			"deletion_time": "",
// @Description			"destroyed": false,
// @Description			"version": 1
// @Description	 		}
// @Description		},
// @Description		"timestamp": "1744706255306",
// @Description		"hmac_data": "5568ca1fcd26f32c742296ff894dab8f93d7b34bb39a2dbfa6f546778cc9b200"
// @Description	}
// @Tags Vault
// @Param basePath path string true "vault basePath"
// @Param userGuid path string true "vault middlePath"
// @Param configName path string true "vault lastPath"
// @Success 200 {object} model.HybridPayload
// @Failure 404 {object} string
// @Failure 500 {object} string
// @Router /v1/vault/{basePath}/{userGuid}/{configName} [get]
func getSecret(wr http.ResponseWriter, r *http.Request) {
	commonHeader(&wr)

	vars := mux.Vars(r)
	basePath := vars["basePath"]
	userGuid := vars["userGuid"]
	configName := vars["configName"]

	leasePath := mainKV + "data/" + basePath + "/" + userGuid + "/" + configName

	result, err := action.DoVault(leasePath, "read", nil)
	resultString, err := encodePayload(result)
	if err != nil {
		wr.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(wr, err)
		return
	}
	resultjson, _ := json.Marshal(resultString)
	wr.Header().Add("Content-type", "application/json")

	if err == nil {
		wr.WriteHeader(http.StatusOK)
		wr.Write(resultjson)
	} else if err.Error() == "secret is nil" {
		wr.WriteHeader(http.StatusNotFound)
		fmt.Fprint(wr, err)
	} else {
		wr.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(wr, errors.New("an unknown error occurred"))
	}
}

// @Summary secret read vault
// @Description Read the value stored in the vault.
// @Tags Vault
// @Param basePath path string true "vault basePath"
// @Param userGuid path string true "vault middlePath"
// @Param configName path string true "vault lastPath"
// @Success 200 {object} string
// @Failure 500 {object} string
// @Router /v1/vault/{basePath}/{userGuid}/{configName} [delete]
func deleteSecret(wr http.ResponseWriter, r *http.Request) {

	commonHeader(&wr)

	vars := mux.Vars(r)
	basePath := vars["basePath"]
	userGuid := vars["userGuid"]
	configName := vars["configName"]

	leasePath := mainKV + "data/" + basePath + "/" + userGuid + "/" + configName

	result, err := action.DoVault(leasePath, "delete", nil)
	resultjson, _ := json.Marshal(result)
	wr.Header().Add("Content-type", "application/json")
	if err != nil && err.Error() != "secret is nil" {
		wr.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(wr, errors.New("failed to clear data successfully"))
	}

	leasePath = mainKV + "metadata/" + basePath + "/" + userGuid + "/" + configName

	result, err = action.DoVault(leasePath, "delete", nil)

	resultjson, _ = json.Marshal(result)

	if (err != nil && err.Error() == "secret is nil") || (result != nil) {
		wr.WriteHeader(http.StatusOK)
		if string(resultjson) == "null" {
			fmt.Fprint(wr, errors.New("completed your delete request"))
		} else {
			wr.Write(resultjson)
		}
	} else {
		wr.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(wr, errors.New("failed to clear metadata successfully"))
	}

}
