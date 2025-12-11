package config

import (
	"github.com/gofiber/fiber/v2/log"
	"github.com/spf13/viper"
	"os"
	"strings"
)

var Env *envConfigs

func init() {
	Env = loadEnvVariables()
}

type envConfigs struct {
	IsEncryption           string `mapstructure:"IsEncryption"`
	VaultUrl               string `mapstructure:"VaultUrl"`
	VaultRoleId            string `mapstructure:"VaultRoleId"`
	VaultSecretId          string `mapstructure:"VaultSecretId"`
	KeycloakUrl            string `mapstructure:"KeycloakUrl"`
	KeycloakCpClientId     string `mapstructure:"KeycloakCpClientId"`
	KeycloakCpClientSecret string `mapstructure:"KeycloakCpClientSecret"`
	KeycloakCpRealm        string `mapstructure:"KeycloakCpRealm"`
	HmacKey                string `mapstructure:"HmacKey"`
	PrivateKey             string `mapstructure:"PrivateKey"`
	PublicKey              string `mapstructure:"PublicKey"`
}

func loadEnvVariables() (config *envConfigs) {
	viper.AddConfigPath(".")
	viper.SetConfigName("config")
	viper.SetConfigType("env")

	if err := viper.ReadInConfig(); err != nil {
		if os.Getenv("UNIT_TEST") == "1" {
			log.Warnf("Skipping config file read in test: %v", err)
			return &envConfigs{}
		}
		log.Fatal("Error reading env file", err)
	}
	if err := viper.Unmarshal(&config); err != nil {
		log.Fatal(err)
	}
	config.PrivateKey = strings.ReplaceAll(config.PrivateKey, `\n`, "\n")
	config.PublicKey = strings.ReplaceAll(config.PublicKey, `\n`, "\n")
	return
}
