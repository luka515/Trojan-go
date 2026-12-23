package mysql

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	// MySQL Driver
	_ "github.com/go-sql-driver/mysql"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/config"
	"github.com/p4gefau1t/trojan-go/log"
	"github.com/p4gefau1t/trojan-go/statistic"
	"github.com/p4gefau1t/trojan-go/statistic/memory"
)

const Name = "MYSQL"

type Authenticator struct {
	*memory.Authenticator
	db             *sql.DB
	updateDuration time.Duration
	ctx            context.Context
}

func (a *Authenticator) pullUsers() error {
	queryCtx, cancel := context.WithTimeout(a.ctx, 15*time.Second)
	defer cancel()

	rows, err := a.db.QueryContext(queryCtx, "SELECT password,quota,download,upload FROM users")
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var hash string
		var quota, download, upload int64
		if err := rows.Scan(&hash, &quota, &download, &upload); err != nil {
			log.Error(common.NewError("failed to obtain data from the query result").Base(err))
			break
		}
		if download+upload < quota || quota < 0 {
			a.AddUser(hash)
		} else {
			a.DelUser(hash)
		}
	}
	return rows.Err()
}

func (a *Authenticator) updater() {
	checkRate := a.updateDuration
	if checkRate <= 0 {
		checkRate = 30 * time.Second
	}
	ticker := time.NewTicker(checkRate)
	defer ticker.Stop()

	for {
		for _, user := range a.ListUsers() {
			// swap upload and download for users
			hash := user.Hash()
			sent, recv := user.ResetTraffic()
			if sent == 0 && recv == 0 {
				continue
			}

			execCtx, cancel := context.WithTimeout(a.ctx, 10*time.Second)
			s, err := a.db.ExecContext(execCtx, "UPDATE `users` SET `upload`=`upload`+?, `download`=`download`+? WHERE `password`=?;", recv, sent, hash)
			cancel()
			if err != nil {
				log.Error(common.NewError("failed to update data to user table").Base(err))
				continue
			}
			if r, err := s.RowsAffected(); err == nil && r == 0 {
				a.DelUser(hash)
			}
		}
		log.Info("buffered data has been written into the database")

		if err := a.pullUsers(); err != nil {
			log.Error(common.NewError("failed to pull data from the database").Base(err))
		}

		select {
		case <-ticker.C:
		case <-a.ctx.Done():
			log.Debug("MySQL daemon exiting...")
			return
		}
	}
}

func (a *Authenticator) Close() error {
	_ = a.Authenticator.Close()
	if a.db != nil {
		return a.db.Close()
	}
	return nil
}

func connectDatabase(driverName, username, password, ip string, port int, dbName string) (*sql.DB, error) {
	path := strings.Join([]string{username, ":", password, "@tcp(", ip, ":", fmt.Sprintf("%d", port), ")/", dbName, "?charset=utf8&timeout=10s"}, "")
	db, err := sql.Open(driverName, path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(5 * time.Minute)
	return db, nil
}

func NewAuthenticator(ctx context.Context) (statistic.Authenticator, error) {
	cfg := config.FromContext(ctx, Name).(*Config)
	db, err := connectDatabase(
		"mysql",
		cfg.MySQL.Username,
		cfg.MySQL.Password,
		cfg.MySQL.ServerHost,
		cfg.MySQL.ServerPort,
		cfg.MySQL.Database,
	)
	if err != nil {
		return nil, common.NewError("Failed to connect to database server").Base(err)
	}
	memoryAuth, err := memory.NewAuthenticator(ctx)
	if err != nil {
		db.Close()
		return nil, err
	}
	a := &Authenticator{
		db:             db,
		ctx:            ctx,
		updateDuration: time.Duration(cfg.MySQL.CheckRate) * time.Second,
		Authenticator:  memoryAuth.(*memory.Authenticator),
	}
	go a.updater()
	log.Debug("mysql authenticator created")
	return a, nil
}

func init() {
	statistic.RegisterAuthenticatorCreator(Name, NewAuthenticator)
}
