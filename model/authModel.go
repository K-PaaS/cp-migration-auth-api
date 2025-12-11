package model

import (
	gocloak "github.com/Nerzal/gocloak/v13"
)

type Keycloak struct {
	Gocloak      gocloak.GoCloak `json:"gocloak"`
	ClientId     string          `json:"clientId"`
	ClientSecret string          `json:"clientSecret"`
	Realm        string          `json:"realm"`
}
