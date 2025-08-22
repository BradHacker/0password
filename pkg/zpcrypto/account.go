package zpcrypto

type Account struct {
	Email     string     `json:"email"`
	Name      string     `json:"name"`
	SecretKey *SecretKey `json:"secret_key"`
}
