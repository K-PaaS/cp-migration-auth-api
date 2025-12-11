package model

type PayloadSwaggerModel struct {
	Payload string `json:"payload" example:{"payload": "AIaPOg8910uosMTwJHJlT7EAh+oPdLrNQ/SM7HKoQC6S+Alp2bJZRlQwRqUrOkixnKOM9bTf/qVF2vb/karFGzja0zRqTyBMbP3MotkRf6uq7tlgBN6At8s79Uoi0/OEALJDvyomYH0mECCsJDV0i5evgAgBQyD6DlXs8c2cMy+fTGbucqeqZpqk1uyv/aU9jswiCFQTG5SCv26NNrC4i3TP+2Z8DSRLp85xt5hf2CryLSfVhirzcEbQIzPxM3Lt4nqanbqsupI8bVndSmIuqiLiNeXB+tsZwreX/DxcWLCWpzYIzBz02xSpEj9PenGc/ao03pmoWmZy83eKP2M+hlIOmHUJelrTIGAddefqBPavLu9o+cj7faC6xGlzw3dGBoqiVjJ2amZGF0kqqMRMJ2mrSHELTyL4N2Ah2+JVRiTqK0i+u6mOZ8aJ0mVHncYIx5b8fWEyVm89yt/agypLyji4ekyX97kd9U+RPUFDcOu1nlE1L21j2t/Jv9ytw9IYIHrx2h2Fs8LhY0TqHZgiypB/nScL0Us0WWFc7l5GjP0/EbzoWAMbIFUeiIp2c0WLbxC7C3xZ+dxAf5hjK3/FdDYen84IoShH0uVBduGoUkUgm5+c9lX32zOUuF4xDc/JWIWHN4yrrMmPJN1cfLfizRp0/zlG8Zrrody324YzCiw="}`
}

type VaultSwaggerModel struct {
	CreateTime      string `json:"create_time" example:"2025-04-22T02:14:23.654814491Z"`
	Custom_metadata string `json:"custom_metadata"`
	Deletion_time   string `json:"deletion_time" example:""`
	Destroyed       bool   `json:"destroyed" example:false`
	Version         string `json:"version" example:"1"`
}
