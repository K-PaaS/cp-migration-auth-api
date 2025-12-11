package model

type Config struct {
	VaultServerUrl       string `yaml:"vaultServerUrl"`
	VaultId              string `yaml:"vaultId"`
	VaultSecretId        string `yaml:"vaultSecretId"`
	KeycloakServerUrl    string `yaml:"keycloakServerUrl"`
	KeycloakClientId     string `yaml:"keycloakClientId"`
	KeycloakClientSecret string `yaml:"keycloakClientSecret"`
	KeycloakRealm        string `yaml:"keycloakRealm"`
	HmacKey              string `yaml:"hmacKey"`
	PrivateKey           string `yaml:"privateKey"`
	PublicKey            string `yaml:"publicKey"`
}
