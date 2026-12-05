package main

// Removing a device ends its sync at once (ADR 0010, ADR 0012): after
// /account/revoke and /account/revoke-all, identity asks go-sync to drop the
// account's cached data keys, so the removed device's next request asks the
// vault again and is refused. A failed call changes nothing for the person:
// the device is removed and the key lapses within 15 minutes in any case.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"
)

const (
	syncForgetPath    = "/admin/vault/forget"
	syncForgetTimeout = 3 * time.Second
)

// forgetKeys asks go-sync to drop x:<xid>'s cached keys. Anything but a 200 is
// an error. Errors name no account and no secret.
func (c *syncAdminClient) forgetKeys(ctx context.Context, xid string) error {
	ctx, cancel := context.WithTimeout(ctx, syncForgetTimeout)
	defer cancel()
	body, err := json.Marshal(map[string]string{"account_id": "x:" + xid})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url+syncForgetPath, bytes.NewReader(body))
	if err != nil {
		return errors.New("bad SYNC_ADMIN_URL")
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return errors.New("go-sync unreachable")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("go-sync answered %d", resp.StatusCode)
	}
	return nil
}

// forgetSyncKeys calls forgetKeys and logs a failure. It does nothing when
// account deletion is not configured, and holds no lock.
func (a *App) forgetSyncKeys(xid string) {
	if a.syncAdmin == nil {
		return
	}
	if err := a.syncAdmin.forgetKeys(context.Background(), xid); err != nil {
		log.Printf("device removal: go-sync did not forget the account's keys (they lapse within 15 minutes): %v", err)
	}
}
