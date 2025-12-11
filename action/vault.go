package action

import (
	"cp-vault-api/config"
	"errors"
	"fmt"
	"log"

	"github.com/hashicorp/vault/api"
)

var (
	vaultURL string
	roleId   string
	secretId string
)

// DI hooks for testing.
var (
	newVaultClientFn = NewVaultClient
	authUserFn       = func(c *Client) (string, error) { return c.AuthUser() }
	vaultLogicalOp   = defaultVaultLogicalOp
)

func defaultVaultLogicalOp(client *Client, cmd string, secretPath string, data map[string]interface{}) (*api.Secret, error) {
	switch cmd {
	case "read":
		return client.Client.Logical().Read(secretPath)
	case "list":
		return client.Client.Logical().List(secretPath)
	case "write", "update":
		return client.Client.Logical().Write(secretPath, data)
	case "delete":
		return client.Client.Logical().Delete(secretPath)
	default:
		return nil, errors.New("don't right cmd")
	}
}

type Client struct {
	Token         string
	Client        *api.Client
	LeaseDuration int
}

type appRoleLogin struct {
	RoleID   string `json:"role_id"`
	SecretID string `json:"secret_id"`
}

func init() {
	vaultURL = config.Env.VaultUrl
	roleId = config.Env.VaultRoleId
	secretId = config.Env.VaultSecretId

}

func NewVaultClient() (*Client, error) {
	vaultClient := Client{}

	/*
		client, err := api.NewClient(&api.Config{
			Address: vaultURL,
		})*/
	config := &api.Config{
		Address: vaultURL,
	}

	tlsConfig := &api.TLSConfig{
		Insecure: true,
	}

	if err := config.ConfigureTLS(tlsConfig); err != nil {
		return nil, err
	}
	client, err := api.NewClient(config)
	if err != nil {
		return nil, err
	}

	vaultClient.Client = client

	return &vaultClient, nil
}

func (vaultClient *Client) AuthUser() (string, error) {
	request := vaultClient.Client.NewRequest("POST", "/v1/auth/approle/login")

	login := appRoleLogin{SecretID: secretId, RoleID: roleId}

	if err := request.SetJSONBody(login); err != nil {
		return "", err
	}

	resp, err := vaultClient.Client.RawRequest(request)
	if err != nil {
		return "", err
	}

	defer resp.Body.Close()

	secret, err := api.ParseSecret(resp.Body)
	if err != nil {
		return "", err
	}

	return secret.Auth.ClientToken, nil
}

func DoVault(secretPath string, cmd string, data map[string]interface{}) (map[string]interface{}, error) {
	client, err := newVaultClientFn()
	if err != nil {
		log.Println("NewVaultClient() :: ", err)
		return nil, err
	}

	token, err := authUserFn(client)
	if err != nil {
		log.Println("client.AuthUser() :: ", err)
		return nil, err
	}

	client.Client.SetToken(token)
	var secret *api.Secret

	secret, err = vaultLogicalOp(client, cmd, secretPath, data)
	if secret == nil {
		//err = fmt.Errorf("secret is nil(%s)", secretPath)
		err = fmt.Errorf("secret is nil")
		return nil, err
	}

	return secret.Data, err

}
