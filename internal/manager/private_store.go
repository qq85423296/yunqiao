package manager

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"yunqiao/internal/privateaccess"
)

const privateAdmin = "manager-admin"

// privateStore owns independent ledger and vault handles. Its mutex serializes
// credential creation with HTTP writes; ledger transactions provide durable CAS.
// A separate lock database excludes other manager processes while credentials are
// generated or reconciled, without holding a write transaction on the manager DB.
type privateStore struct {
	mu                 sync.Mutex
	ledger             *privateaccess.Ledger
	db                 *sql.DB
	vault              *privateaccess.Vault
	vaultPath          string
	generateCredential func() (string, error)
	lockDB             *sql.DB
	lockConn           *sql.Conn
	closed             bool
}

func openPrivateStore(dbPath, workDir string, optionalNow ...func() time.Time) (result *privateStore, returnErr error) {
	if len(optionalNow) > 1 || len(optionalNow) == 1 && optionalNow[0] == nil {
		return nil, privateaccess.ErrLedgerInvalid
	}
	now := time.Now
	if len(optionalNow) == 1 {
		now = optionalNow[0]
	}
	root, err := filepath.Abs(workDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		return nil, err
	}
	lockDB, lockConn, err := acquirePrivateStoreLock(root)
	if err != nil {
		return nil, err
	}
	var ledger *privateaccess.Ledger
	var db *sql.DB
	var vault *privateaccess.Vault
	defer func() {
		if returnErr == nil {
			return
		}
		if vault != nil {
			_ = vault.Close()
		}
		if db != nil {
			_ = db.Close()
		}
		if ledger != nil {
			_ = ledger.Close()
		}
		_, _ = lockConn.ExecContext(context.Background(), "ROLLBACK")
		_ = lockConn.Close()
		_ = lockDB.Close()
	}()
	ledger, err = privateaccess.OpenLedgerWithClock(dbPath, now)
	if err != nil {
		return nil, err
	}
	db, err = sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}
	// All uses of this handle are serialized by privateStore.mu. Keeping one
	// connection makes its busy timeout deterministic as well.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if _, err = db.Exec("PRAGMA busy_timeout=5000"); err != nil {
		return nil, err
	}
	vaultPath := filepath.Join(root, "private-vault")
	vault, err = privateaccess.NewVault(vaultPath)
	if err != nil {
		return nil, err
	}
	result = &privateStore{ledger: ledger, db: db, vault: vault, vaultPath: vaultPath, generateCredential: vault.Generate, lockDB: lockDB, lockConn: lockConn}
	if err := result.reconcileVault(); err != nil {
		return nil, err
	}
	return result, nil
}

// acquirePrivateStoreLock holds an EXCLUSIVE transaction until Close. SQLite
// releases it after a process crash, unlike a stale pid/lock file. A second
// manager fails immediately rather than deleting another process's newly
// generated, not-yet-committed credential during startup reconciliation.
func acquirePrivateStoreLock(root string) (*sql.DB, *sql.Conn, error) {
	path := filepath.Join(root, "private-store.lock.db")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, nil, err
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	if err := file.Close(); err != nil {
		return nil, nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	conn, err := db.Conn(context.Background())
	if err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	if _, err = conn.ExecContext(context.Background(), "PRAGMA busy_timeout=0"); err != nil {
		_ = conn.Close()
		_ = db.Close()
		return nil, nil, err
	}
	if _, err = conn.ExecContext(context.Background(), "BEGIN EXCLUSIVE"); err != nil {
		_ = conn.Close()
		_ = db.Close()
		return nil, nil, fmt.Errorf("private manager store is already active: %w", err)
	}
	return db, conn, nil
}

func (p *privateStore) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	var vaultErr, dbErr, ledgerErr, rollbackErr, lockConnErr, lockDBErr error
	if p.vault != nil {
		vaultErr = p.vault.Close()
	}
	if p.db != nil {
		dbErr = p.db.Close()
	}
	if p.ledger != nil {
		ledgerErr = p.ledger.Close()
	}
	// Keep the exclusion lock until all credential and database handles are shut.
	if p.lockConn != nil {
		_, rollbackErr = p.lockConn.ExecContext(context.Background(), "ROLLBACK")
		lockConnErr = p.lockConn.Close()
	}
	if p.lockDB != nil {
		lockDBErr = p.lockDB.Close()
	}
	return errors.Join(vaultErr, dbErr, ledgerErr, rollbackErr, lockConnErr, lockDBErr)
}

func (p *privateStore) generatePrivateCredentials(count int) (refs []string, returnErr error) {
	if p.vault == nil || p.generateCredential == nil || count < 1 {
		return nil, privateaccess.ErrVaultClosed
	}
	defer func() {
		if returnErr != nil && len(refs) != 0 {
			returnErr = errors.Join(returnErr, p.discardSecretsIfOrphan(refs))
		}
	}()
	for len(refs) < count {
		ref, err := p.generateCredential()
		if err != nil {
			return refs, err
		}
		if _, ok := privateVaultName(ref); !ok {
			return refs, privateaccess.ErrInvalidVaultRef
		}
		refs = append(refs, ref)
	}
	return refs, nil
}

func validStoredGrantCredentialRefs(grant privateaccess.LedgerGrant) bool {
	if _, ok := privateVaultName(grant.SecretRef); !ok {
		return false
	}
	// Legacy operation snapshots and terminal records may omit both role refs.
	// Their historical secret_ref remains mandatory; replay is not authorization.
	if grant.ProviderCredentialRef == "" || grant.VisitorCredentialRef == "" {
		return grant.ProviderCredentialRef == "" && grant.VisitorCredentialRef == ""
	}
	if _, ok := privateVaultName(grant.ProviderCredentialRef); !ok {
		return false
	}
	if _, ok := privateVaultName(grant.VisitorCredentialRef); !ok {
		return false
	}
	return grant.SecretRef != grant.ProviderCredentialRef && grant.SecretRef != grant.VisitorCredentialRef && grant.ProviderCredentialRef != grant.VisitorCredentialRef
}

// createPrivateRelayInstance is an internal allocation method, not an HTTP or
// lifecycle endpoint. The caller supplies the explicit port; no service starts.
func (p *privateStore) createPrivateRelayInstance(owner, instanceID, deviceID string, bindPort int) (result privateaccess.PrivateRelayInstance, returnErr error) {
	refs, err := p.generatePrivateCredentials(2)
	if err != nil {
		return result, err
	}
	admissionRef := refs[0]
	pluginRef := refs[1]
	defer func() {
		if returnErr != nil || result.AdmissionCredentialRef != admissionRef || result.PluginCredentialRef != pluginRef {
			if cleanupErr := p.discardSecretsIfOrphan(refs); cleanupErr != nil {
				returnErr = errors.Join(returnErr, cleanupErr)
			}
		}
	}()
	input := privateaccess.PrivateRelayInstance{InstanceID: instanceID, DeviceID: deviceID, AdmissionCredentialRef: admissionRef, PluginCredentialRef: pluginRef, BindPort: bindPort}
	if err := p.ledger.CreatePrivateRelayInstance(owner, input); err != nil {
		return result, err
	}
	result, returnErr = p.ledger.PrivateRelayInstanceByDevice(deviceID)
	return result, returnErr
}

func privateDigest(v any) string {
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (p *privateStore) prior(op privateaccess.LedgerOperation, now time.Time) (privateaccess.LedgerResult, bool, error) {
	var raw string
	err := p.db.QueryRow(`SELECT result FROM private_ledger_operations WHERE actor=? AND interface=? AND target=? AND key=? AND created_at>?`, op.Actor, op.Interface, op.Target, op.Key, now.Add(-24*time.Hour).UnixNano()).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return privateaccess.LedgerResult{}, false, nil
	}
	if err != nil {
		return privateaccess.LedgerResult{}, false, err
	}
	var v privateaccess.LedgerResult
	err = json.Unmarshal([]byte(raw), &v)
	return v, true, err
}

func (p *privateStore) hasOperation(op privateaccess.LedgerOperation) (bool, error) {
	var one int
	err := p.db.QueryRow(`SELECT 1 FROM private_ledger_operations WHERE actor=? AND interface=? AND target=? AND key=?`, op.Actor, op.Interface, op.Target, op.Key).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// reconcileVault runs only while the process-exclusive store lock is held. It
// removes complete credentials left between vault publication and ledger commit,
// plus private temporary files left by a crash. Unknown, damaged, or referenced
// entries are never deleted; any such inconsistency fails startup closed.
func (p *privateStore) reconcileVault() error {
	referenced := make(map[string]struct{})
	addReference := func(ref string) error {
		name, ok := privateVaultName(ref)
		if !ok {
			return errors.New("private vault contains an invalid stored reference")
		}
		if _, duplicate := referenced[name]; duplicate {
			return errors.New("private vault credential has multiple roles or owners")
		}
		referenced[name] = struct{}{}
		return nil
	}
	rows, err := p.db.Query(`SELECT id,secret_ref,provider_credential_ref,visitor_credential_ref,revoked FROM access_grants`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id, secretRef, providerRef, visitorRef string
		var revoked bool
		if err := rows.Scan(&id, &secretRef, &providerRef, &visitorRef, &revoked); err != nil {
			_ = rows.Close()
			return err
		}
		if err := addReference(secretRef); err != nil {
			_ = rows.Close()
			return err
		}
		if providerRef == "" || visitorRef == "" {
			// v5 migration has already fenced legacy active rows. Both role refs
			// may remain empty only on that terminal compatibility path.
			if !revoked || providerRef != "" || visitorRef != "" {
				_ = rows.Close()
				return errors.New("active or damaged private grant lacks independent role credentials")
			}
			continue
		}
		if err := addReference(providerRef); err != nil {
			_ = rows.Close()
			return err
		}
		if err := addReference(visitorRef); err != nil {
			_ = rows.Close()
			return err
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	var invalidInstances int
	if err := p.db.QueryRow(`SELECT count(*) FROM private_relay_instances i WHERE
		i.purpose<>'private-access'
		OR typeof(i.bind_port)<>'integer' OR i.bind_port<1 OR i.bind_port>65535
		OR typeof(i.generation)<>'integer' OR i.generation<1
		OR typeof(i.revocation_epoch)<>'integer' OR i.revocation_epoch<1
		OR typeof(i.revoked)<>'integer' OR i.revoked NOT IN (0,1)
		OR typeof(i.revoked_at)<>'integer' OR i.revoked_at<0
		OR (i.revoked=0 AND i.revoked_at<>0) OR (i.revoked=1 AND i.revoked_at=0)
		OR (i.revoked=0 AND i.plugin_credential_ref='')
		OR (i.plugin_credential_ref<>'' AND i.admission_credential_ref=i.plugin_credential_ref)
		OR NOT EXISTS(SELECT 1 FROM private_experimental_endpoints e WHERE e.role='provider' AND e.device_id=i.device_id)
		OR (SELECT e.revoked FROM private_experimental_endpoints e WHERE e.role='provider' AND e.device_id=i.device_id)<>i.revoked
		OR EXISTS(SELECT 1 FROM private_ledger_device_tombstones t WHERE t.device_id=i.device_id)<>i.revoked`).Scan(&invalidInstances); err != nil {
		return err
	}
	if invalidInstances != 0 {
		return errors.New("private relay instance generation or revocation state is inconsistent")
	}
	instanceRows, err := p.db.Query(`SELECT admission_credential_ref,plugin_credential_ref,revoked FROM private_relay_instances`)
	if err != nil {
		return err
	}
	for instanceRows.Next() {
		var admissionRef, pluginRef string
		var revoked bool
		if err := instanceRows.Scan(&admissionRef, &pluginRef, &revoked); err != nil {
			_ = instanceRows.Close()
			return err
		}
		if err := addReference(admissionRef); err != nil {
			_ = instanceRows.Close()
			return err
		}
		if pluginRef == "" {
			// v6 migration has already fenced legacy active rows. Only that
			// terminal compatibility path may omit a plugin credential.
			if !revoked {
				_ = instanceRows.Close()
				return errors.New("active private relay instance lacks plugin credential")
			}
			continue
		}
		if err := addReference(pluginRef); err != nil {
			_ = instanceRows.Close()
			return err
		}
	}
	if err := instanceRows.Err(); err != nil {
		_ = instanceRows.Close()
		return err
	}
	if err := instanceRows.Close(); err != nil {
		return err
	}

	root, err := os.OpenRoot(p.vaultPath)
	if err != nil {
		return err
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	entries, readErr := dir.ReadDir(-1)
	closeErr := dir.Close()
	if readErr != nil {
		return readErr
	}
	if closeErr != nil {
		return closeErr
	}
	found := make(map[string]struct{})
	pendingRemoved := false
	for _, entry := range entries {
		name := entry.Name()
		switch {
		case privateVaultHex(name):
			info, err := root.Lstat(name)
			if err != nil {
				return err
			}
			if !privateVaultRegular(info, 32, true) {
				return errors.New("private vault contains an unsafe credential entry")
			}
			if _, ok := referenced[name]; ok {
				found[name] = struct{}{}
				continue
			}
			if err := p.vault.Delete("vault:" + name); err != nil {
				return err
			}
		case strings.HasPrefix(name, ".pending-") && privateVaultHex(strings.TrimPrefix(name, ".pending-")):
			info, err := root.Lstat(name)
			if err != nil {
				return err
			}
			// A pending file can contain a partial write, hence the size bound.
			if !privateVaultRegular(info, 32, false) {
				return errors.New("private vault contains an unsafe pending entry")
			}
			if err := root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			pendingRemoved = true
		default:
			return errors.New("private vault contains an unknown entry")
		}
	}
	for name := range referenced {
		if _, ok := found[name]; !ok {
			return errors.New("private vault is missing a referenced credential")
		}
	}
	if pendingRemoved {
		dir, err := root.Open(".")
		if err != nil {
			return err
		}
		syncErr := dir.Sync()
		closeErr := dir.Close()
		if syncErr != nil {
			return syncErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func privateVaultRegular(info os.FileInfo, maxSize int64, exact bool) bool {
	if info == nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || info.Size() < 0 || info.Size() > maxSize {
		return false
	}
	return !exact || info.Size() == maxSize
}

func privateVaultName(ref string) (string, bool) {
	name := strings.TrimPrefix(ref, "vault:")
	return name, strings.HasPrefix(ref, "vault:") && privateVaultHex(name)
}

func privateVaultHex(name string) bool {
	if len(name) != 64 {
		return false
	}
	for _, c := range name {
		if !((c >= '0' && c <= '9') || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// discardSecretIfOrphan never deletes a reference that made it into any
// committed grant role or instance, including after an ambiguous COMMIT.
func (p *privateStore) discardSecretIfOrphan(ref string) error {
	if _, ok := privateVaultName(ref); !ok {
		return privateaccess.ErrInvalidVaultRef
	}
	var count int
	if err := p.db.QueryRow(`SELECT
		(SELECT count(*) FROM access_grants WHERE secret_ref=? OR provider_credential_ref=? OR visitor_credential_ref=?)
		+ (SELECT count(*) FROM private_relay_instances WHERE admission_credential_ref=? OR plugin_credential_ref=?)`, ref, ref, ref, ref, ref).Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return nil
	}
	return p.vault.Delete(ref)
}

func (p *privateStore) discardSecretsIfOrphan(refs []string) error {
	var cleanupErrors []error
	for _, ref := range refs {
		if err := p.discardSecretIfOrphan(ref); err != nil {
			cleanupErrors = append(cleanupErrors, err)
		}
	}
	return errors.Join(cleanupErrors...)
}
