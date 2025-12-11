package model

type StorageConfig struct {
	StorageType     string `json:"storageType"`
	Endpoint        string `json:"endpoint"`
	AccessKeyID     string `json:"accessKeyId"`
	SecretAccessKey string `json:"secretAccessKey"`
}

type VaultStorageConfig struct {
	VaultModel
	StorageConfig StorageConfig `json:"content"`
}
