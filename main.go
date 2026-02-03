package main

import (
	"fmt"
	"net/http"

	"github.com/dgrijalva/jwt-go"
	"github.com/gin-gonic/gin"
	"github.com/golang/protobuf/proto"
	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v2"
)

// User represents a user in the system
type User struct {
	Username string `yaml:"username" json:"username"`
	Password string `yaml:"password" json:"password"`
	Role     string `yaml:"role" json:"role"`
}

// Config represents the application configuration
type Config struct {
	Port  int    `yaml:"port"`
	Users []User `yaml:"users"`
}

var jwtSecret = []byte("super-secret-key")

func main() {
	r := gin.Default()

	r.GET("/", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"message": "Welcome to the vulnerable sample app",
		})
	})

	r.POST("/login", handleLogin)
	r.GET("/protected", authMiddleware(), handleProtected)
	r.POST("/parse-yaml", handleYAMLParse)

	fmt.Println("Server starting on :8080")
	r.Run(":8080")
}

func handleLogin(c *gin.Context) {
	var user User
	if err := c.ShouldBindJSON(&user); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Vulnerable: No proper password verification
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"username": user.Username,
		"role":     user.Role,
	})

	tokenString, err := token.SignedString(jwtSecret)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Could not generate token"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"token": tokenString})
}

func authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		tokenString := c.GetHeader("Authorization")
		if tokenString == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "No token provided"})
			return
		}

		// Using vulnerable jwt-go library
		token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
			return jwtSecret, nil
		})

		if err != nil || !token.Valid {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Invalid token"})
			return
		}

		c.Next()
	}
}

func handleProtected(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"message": "You accessed a protected resource"})
}

func handleYAMLParse(c *gin.Context) {
	var config Config
	body, _ := c.GetRawData()

	// Using vulnerable yaml library
	if err := yaml.Unmarshal(body, &config); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"config": config})
}

// Unused function that imports vulnerable ssh package
func createSSHClient(host string) error {
	config := &ssh.ClientConfig{
		User: "admin",
		Auth: []ssh.AuthMethod{
			ssh.Password("password"),
		},
		// Vulnerable: No host key verification
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}

	_, err := ssh.Dial("tcp", host+":22", config)
	return err
}

// Uses vulnerable gogo/protobuf (CVE-2021-3121)
func useProtobuf() {
	// proto.Clone uses vulnerable protobuf implementation
	_ = proto.Clone
}

// Uses miekg/dns which pulls in vulnerable golang.org/x/net transitively
func performDNSLookup(domain string) (*dns.Msg, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	client := new(dns.Client)
	resp, _, err := client.Exchange(msg, "8.8.8.8:53")
	return resp, err
}
