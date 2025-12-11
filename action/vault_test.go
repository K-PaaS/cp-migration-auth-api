package action

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/hashicorp/vault/api"
)

func withVaultTestHooks(t *testing.T) func() {
	oldNew := newVaultClientFn
	oldAuth := authUserFn
	oldLogic := vaultLogicalOp

	return func() {
		newVaultClientFn = oldNew
		authUserFn = oldAuth
		vaultLogicalOp = oldLogic
	}
}

func TestDoVault_NewVaultClientError(t *testing.T) {
	defer withVaultTestHooks(t)()

	newVaultClientFn = func() (*Client, error) {
		return nil, errors.New("client error")
	}
	authUserFn = func(c *Client) (string, error) {
		return "", nil
	}
	vaultLogicalOp = func(client *Client, cmd string, secretPath string, data map[string]interface{}) (*api.Secret, error) {
		return nil, nil
	}

	res, err := DoVault("path", "read", nil)
	if err == nil || err.Error() != "client error" {
		t.Fatalf("expected client error, got %v", err)
	}
	if res != nil {
		t.Fatalf("expected nil result, got %#v", res)
	}
}

func TestDoVault_AuthUserError(t *testing.T) {
	defer withVaultTestHooks(t)()

	newVaultClientFn = func() (*Client, error) {
		return &Client{Client: &api.Client{}}, nil
	}
	authUserFn = func(c *Client) (string, error) {
		return "", errors.New("auth error")
	}
	vaultLogicalOp = func(client *Client, cmd string, secretPath string, data map[string]interface{}) (*api.Secret, error) {
		return nil, nil
	}

	res, err := DoVault("path", "read", nil)
	if err == nil || err.Error() != "auth error" {
		t.Fatalf("expected auth error, got %v", err)
	}
	if res != nil {
		t.Fatalf("expected nil result, got %#v", res)
	}
}

func TestDoVault_SecretNil(t *testing.T) {
	defer withVaultTestHooks(t)()

	newVaultClientFn = func() (*Client, error) {
		return &Client{Client: &api.Client{}}, nil
	}
	authUserFn = func(c *Client) (string, error) {
		return "token", nil
	}
	vaultLogicalOp = func(client *Client, cmd string, secretPath string, data map[string]interface{}) (*api.Secret, error) {
		return nil, errors.New("underlying error")
	}

	res, err := DoVault("path", "read", nil)
	if err == nil || err.Error() != "secret is nil" {
		t.Fatalf("expected secret is nil error, got %v", err)
	}
	if res != nil {
		t.Fatalf("expected nil result, got %#v", res)
	}
}

func TestDoVault_Success(t *testing.T) {
	defer withVaultTestHooks(t)()

	newVaultClientFn = func() (*Client, error) {
		return &Client{Client: &api.Client{}}, nil
	}
	authUserFn = func(c *Client) (string, error) {
		return "token", nil
	}
	expected := map[string]interface{}{"key": "value"}
	vaultLogicalOp = func(client *Client, cmd string, secretPath string, data map[string]interface{}) (*api.Secret, error) {
		return &api.Secret{Data: expected}, nil
	}

	res, err := DoVault("path", "read", nil)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if res == nil || res["key"] != "value" {
		t.Fatalf("unexpected result: %#v", res)
	}
}

func TestDefaultVaultLogicalOp_InvalidCmd(t *testing.T) {
	// defaultVaultLogicalOp should not dereference client for unknown cmd
	secret, err := defaultVaultLogicalOp(&Client{}, "invalid", "some/path", nil)
	if err == nil || err.Error() != "don't right cmd" {
		t.Fatalf("expected don't right cmd error, got %v", err)
	}
	if secret != nil {
		t.Fatalf("expected nil secret for invalid cmd, got %#v", secret)
	}
}

func TestNewVaultClient_Success(t *testing.T) {
	client, err := NewVaultClient()
	if err != nil {
		t.Fatalf("expected no error from NewVaultClient, got %v", err)
	}
	if client == nil || client.Client == nil {
		t.Fatalf("expected non-nil client and underlying api.Client")
	}
}

func TestDoVault_LogicalOpErrorWithSecret(t *testing.T) {
	defer withVaultTestHooks(t)()

	newVaultClientFn = func() (*Client, error) {
		return &Client{Client: &api.Client{}}, nil
	}
	authUserFn = func(c *Client) (string, error) {
		return "token", nil
	}
	vaultLogicalOp = func(client *Client, cmd string, secretPath string, data map[string]interface{}) (*api.Secret, error) {
		return &api.Secret{Data: map[string]interface{}{"foo": "bar"}}, errors.New("kv error")
	}

	res, err := DoVault("some/path", "read", nil)
	if err == nil || err.Error() != "kv error" {
		t.Fatalf("expected kv error, got %v", err)
	}
	if res == nil || res["foo"] != "bar" {
		t.Fatalf("unexpected result data: %#v", res)
	}
}

// roundTripperFunc is a helper to stub HTTP responses for vault api client.
type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestAuthUser_Success(t *testing.T) {
	defer withVaultTestHooks(t)()

	// stub appRole values used inside AuthUser
	roleId = "role"
	secretId = "secret"

	// stub HTTP client so RawRequest returns a fake Vault login response
	httpClient := &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			// minimal Vault auth response body
			body := `{"auth":{"client_token":"test-token"}}`
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(body)),
				Header:     make(http.Header),
				Request:    req,
			}, nil
		}),
	}

	cfg := &api.Config{
		Address:    "http://example.com",
		HttpClient: httpClient,
	}
	client, err := api.NewClient(cfg)
	if err != nil {
		t.Fatalf("failed to create vault api client: %v", err)
	}

	vaultClient := &Client{Client: client}

	token, err := vaultClient.AuthUser()
	if err != nil {
		t.Fatalf("expected no error from AuthUser, got %v", err)
	}
	if token != "test-token" {
		t.Fatalf("expected token test-token, got %q", token)
	}
}
