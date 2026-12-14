package main

import (
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"fmt"
	"os/exec"
)

func run(db *sql.DB, user string) {
	// ruleid: cra.go.tls-insecure-skip-verify
	_ = &tls.Config{InsecureSkipVerify: true}
	// ok: cra.go.tls-insecure-skip-verify
	_ = &tls.Config{MinVersion: tls.VersionTLS12}
	// ruleid: cra.go.weak-hash
	_ = md5.Sum([]byte(user))
	// ok: cra.go.weak-hash
	_ = sha256.Sum256([]byte(user))
	// ruleid: cra.go.shell-command
	_ = exec.Command("sh", "-c", "ls "+user)
	// ok: cra.go.shell-command
	_ = exec.Command("ls", user)
	// ruleid: cra.go.sql-sprintf
	_, _ = db.Query(fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", user))
	// ok: cra.go.sql-sprintf
	_, _ = db.Query("SELECT * FROM users WHERE name = $1", user)
}
