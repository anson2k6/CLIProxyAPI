package tenant

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/google/uuid"
	bolt "go.etcd.io/bbolt"
)

var (
	bucketUsers         = []byte("users")
	bucketAPIKeys       = []byte("api_keys")
	bucketAPIKeyHashes  = []byte("api_key_hashes")
	bucketPlans         = []byte("plans")
	bucketSubscriptions = []byte("subscriptions")
	bucketUsageEvents   = []byte("usage_events")
)

// BBoltStore persists multi-tenant data in a local bbolt database file.
type BBoltStore struct {
	db *bolt.DB
}

// NewBBoltStore opens or creates a bbolt database at path and initializes all buckets.
func NewBBoltStore(path string) (*BBoltStore, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: bbolt path is required", ErrInvalidArgument)
	}
	if errMkdir := os.MkdirAll(filepath.Dir(trimmed), 0o700); errMkdir != nil {
		return nil, fmt.Errorf("tenant bbolt: create directory: %w", errMkdir)
	}
	db, errOpen := bolt.Open(trimmed, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if errOpen != nil {
		return nil, fmt.Errorf("tenant bbolt: open %s: %w", trimmed, errOpen)
	}
	errInit := db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{
			bucketUsers,
			bucketAPIKeys,
			bucketAPIKeyHashes,
			bucketPlans,
			bucketSubscriptions,
			bucketUsageEvents,
		} {
			if _, errCreate := tx.CreateBucketIfNotExists(b); errCreate != nil {
				return errCreate
			}
		}
		return nil
	})
	if errInit != nil {
		_ = db.Close()
		return nil, fmt.Errorf("tenant bbolt: init buckets: %w", errInit)
	}
	return &BBoltStore{db: db}, nil
}

// Close closes the underlying bbolt database.
func (s *BBoltStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *BBoltStore) UpsertUser(_ context.Context, user *User) (*User, error) {
	if user == nil || strings.TrimSpace(user.ID) == "" {
		return nil, fmt.Errorf("%w: user id is required", ErrInvalidArgument)
	}
	var out User
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketUsers)
		if existingRaw := b.Get([]byte(user.ID)); existingRaw != nil {
			var existing User
			if errUnmarshal := json.Unmarshal(existingRaw, &existing); errUnmarshal != nil {
				return errUnmarshal
			}
			if user.Email != "" {
				existing.Email = user.Email
			}
			if user.Role != "" {
				existing.Role = user.Role
			}
			if user.Limits != nil {
				copied := *user.Limits
				existing.Limits = &copied
			}
			existing.UpdatedAt = user.UpdatedAt
			out = existing
		} else {
			out = *user
			if user.Limits != nil {
				copied := *user.Limits
				out.Limits = &copied
			}
		}
		raw, errMarshal := json.Marshal(&out)
		if errMarshal != nil {
			return errMarshal
		}
		return b.Put([]byte(out.ID), raw)
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *BBoltStore) GetUser(_ context.Context, userID string) (*User, error) {
	var out User
	err := s.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(bucketUsers).Get([]byte(userID))
		if raw == nil {
			return ErrNotFound
		}
		return json.Unmarshal(raw, &out)
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *BBoltStore) ListUsers(_ context.Context) ([]*User, error) {
	var users []*User
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketUsers).ForEach(func(_, v []byte) error {
			var u User
			if errUnmarshal := json.Unmarshal(v, &u); errUnmarshal != nil {
				return errUnmarshal
			}
			users = append(users, &u)
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(users, func(i, j int) bool {
		return users[i].CreatedAt.Before(users[j].CreatedAt)
	})
	return users, nil
}

func (s *BBoltStore) UpdateUserLimits(_ context.Context, userID string, limits *UserLimits) (*User, error) {
	var out User
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketUsers)
		raw := b.Get([]byte(userID))
		if raw == nil {
			return ErrNotFound
		}
		if errUnmarshal := json.Unmarshal(raw, &out); errUnmarshal != nil {
			return errUnmarshal
		}
		if limits != nil {
			copied := *limits
			out.Limits = &copied
		} else {
			out.Limits = nil
		}
		out.UpdatedAt = time.Now().UTC()
		encoded, errMarshal := json.Marshal(&out)
		if errMarshal != nil {
			return errMarshal
		}
		return b.Put([]byte(userID), encoded)
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *BBoltStore) SetUserDisabled(_ context.Context, userID string, disabled bool) (*User, error) {
	var out User
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketUsers)
		raw := b.Get([]byte(userID))
		if raw == nil {
			return ErrNotFound
		}
		if errUnmarshal := json.Unmarshal(raw, &out); errUnmarshal != nil {
			return errUnmarshal
		}
		out.Disabled = disabled
		out.UpdatedAt = time.Now().UTC()
		encoded, errMarshal := json.Marshal(&out)
		if errMarshal != nil {
			return errMarshal
		}
		return b.Put([]byte(userID), encoded)
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// bboltAPIKeyRecord includes KeyHash for bbolt persistence without exposing it in public JSON.
type bboltAPIKeyRecord struct {
	APIKey
	StoredKeyHash string `json:"key_hash"`
}

func (s *BBoltStore) CreateAPIKey(_ context.Context, key *APIKey) error {
	if key == nil || strings.TrimSpace(key.ID) == "" || strings.TrimSpace(key.KeyHash) == "" {
		return fmt.Errorf("%w: api key id and hash are required", ErrInvalidArgument)
	}
	rec := bboltAPIKeyRecord{
		APIKey:        *key,
		StoredKeyHash: key.KeyHash,
	}
	raw, errMarshal := json.Marshal(&rec)
	if errMarshal != nil {
		return errMarshal
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		if errPutKey := tx.Bucket(bucketAPIKeys).Put([]byte(key.ID), raw); errPutKey != nil {
			return errPutKey
		}
		return tx.Bucket(bucketAPIKeyHashes).Put([]byte(key.KeyHash), []byte(key.ID))
	})
}

func (s *BBoltStore) GetAPIKeyByHash(_ context.Context, keyHash string) (*APIKey, error) {
	var out APIKey
	err := s.db.View(func(tx *bolt.Tx) error {
		keyID := tx.Bucket(bucketAPIKeyHashes).Get([]byte(keyHash))
		if keyID == nil {
			return ErrNotFound
		}
		raw := tx.Bucket(bucketAPIKeys).Get(keyID)
		if raw == nil {
			return ErrNotFound
		}
		var rec bboltAPIKeyRecord
		if errUnmarshal := json.Unmarshal(raw, &rec); errUnmarshal != nil {
			return errUnmarshal
		}
		out = rec.APIKey
		out.KeyHash = rec.StoredKeyHash
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *BBoltStore) GetAPIKeyByID(_ context.Context, keyID string) (*APIKey, error) {
	var out APIKey
	err := s.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(bucketAPIKeys).Get([]byte(keyID))
		if raw == nil {
			return ErrNotFound
		}
		var rec bboltAPIKeyRecord
		if errUnmarshal := json.Unmarshal(raw, &rec); errUnmarshal != nil {
			return errUnmarshal
		}
		out = rec.APIKey
		out.KeyHash = rec.StoredKeyHash
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *BBoltStore) ListAPIKeysByUser(_ context.Context, userID string) ([]*APIKey, error) {
	var keys []*APIKey
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketAPIKeys).ForEach(func(_, v []byte) error {
			var rec bboltAPIKeyRecord
			if errUnmarshal := json.Unmarshal(v, &rec); errUnmarshal != nil {
				return errUnmarshal
			}
			if rec.Scope == APIKeyScopeUser && rec.UserID == userID {
				k := rec.APIKey
				k.KeyHash = rec.StoredKeyHash
				keys = append(keys, &k)
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(keys, func(i, j int) bool {
		return keys[i].CreatedAt.Before(keys[j].CreatedAt)
	})
	return keys, nil
}

func (s *BBoltStore) ListWorkspaceAPIKeys(_ context.Context) ([]*APIKey, error) {
	var keys []*APIKey
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketAPIKeys).ForEach(func(_, v []byte) error {
			var rec bboltAPIKeyRecord
			if errUnmarshal := json.Unmarshal(v, &rec); errUnmarshal != nil {
				return errUnmarshal
			}
			if rec.Scope == APIKeyScopeWorkspace {
				k := rec.APIKey
				k.KeyHash = rec.StoredKeyHash
				keys = append(keys, &k)
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(keys, func(i, j int) bool {
		return keys[i].CreatedAt.Before(keys[j].CreatedAt)
	})
	return keys, nil
}

func (s *BBoltStore) RevokeAPIKey(_ context.Context, keyID string, revokedAt time.Time) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketAPIKeys)
		raw := b.Get([]byte(keyID))
		if raw == nil {
			return ErrNotFound
		}
		var rec bboltAPIKeyRecord
		if errUnmarshal := json.Unmarshal(raw, &rec); errUnmarshal != nil {
			return errUnmarshal
		}
		ts := revokedAt.UTC()
		rec.RevokedAt = &ts
		rec.Disabled = true
		encoded, errMarshal := json.Marshal(&rec)
		if errMarshal != nil {
			return errMarshal
		}
		return b.Put([]byte(keyID), encoded)
	})
}

func (s *BBoltStore) TouchAPIKeyLastUsed(_ context.Context, keyID string, usedAt time.Time) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketAPIKeys)
		raw := b.Get([]byte(keyID))
		if raw == nil {
			return ErrNotFound
		}
		var rec bboltAPIKeyRecord
		if errUnmarshal := json.Unmarshal(raw, &rec); errUnmarshal != nil {
			return errUnmarshal
		}
		ts := usedAt.UTC()
		rec.LastUsedAt = &ts
		encoded, errMarshal := json.Marshal(&rec)
		if errMarshal != nil {
			return errMarshal
		}
		return b.Put([]byte(keyID), encoded)
	})
}

func (s *BBoltStore) UpsertPlan(_ context.Context, plan *SubscriptionPlan) (*SubscriptionPlan, error) {
	if plan == nil || strings.TrimSpace(plan.ID) == "" {
		return nil, fmt.Errorf("%w: plan id is required", ErrInvalidArgument)
	}
	var out SubscriptionPlan
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketPlans)
		out = *plan
		if existingRaw := b.Get([]byte(plan.ID)); existingRaw != nil {
			var existing SubscriptionPlan
			if errUnmarshal := json.Unmarshal(existingRaw, &existing); errUnmarshal == nil && !existing.CreatedAt.IsZero() {
				out.CreatedAt = existing.CreatedAt
			}
		}
		encoded, errMarshal := json.Marshal(&out)
		if errMarshal != nil {
			return errMarshal
		}
		return b.Put([]byte(out.ID), encoded)
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *BBoltStore) GetPlan(_ context.Context, planID string) (*SubscriptionPlan, error) {
	var out SubscriptionPlan
	err := s.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(bucketPlans).Get([]byte(planID))
		if raw == nil {
			return ErrNotFound
		}
		return json.Unmarshal(raw, &out)
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *BBoltStore) ListPlans(_ context.Context) ([]*SubscriptionPlan, error) {
	var plans []*SubscriptionPlan
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketPlans).ForEach(func(_, v []byte) error {
			var p SubscriptionPlan
			if errUnmarshal := json.Unmarshal(v, &p); errUnmarshal != nil {
				return errUnmarshal
			}
			plans = append(plans, &p)
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(plans, func(i, j int) bool {
		return plans[i].ID < plans[j].ID
	})
	return plans, nil
}

func (s *BBoltStore) UpsertUserSubscription(_ context.Context, sub *UserSubscription) (*UserSubscription, error) {
	if sub == nil || strings.TrimSpace(sub.UserID) == "" {
		return nil, fmt.Errorf("%w: subscription user_id is required", ErrInvalidArgument)
	}
	var out UserSubscription
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketSubscriptions)
		out = *sub
		if existingRaw := b.Get([]byte(sub.UserID)); existingRaw != nil {
			var existing UserSubscription
			if errUnmarshal := json.Unmarshal(existingRaw, &existing); errUnmarshal == nil {
				if out.ID == "" {
					out.ID = existing.ID
				}
				if !existing.CreatedAt.IsZero() {
					out.CreatedAt = existing.CreatedAt
				}
			}
		}
		if out.ID == "" {
			out.ID = "sub_" + uuid.NewString()
		}
		encoded, errMarshal := json.Marshal(&out)
		if errMarshal != nil {
			return errMarshal
		}
		return b.Put([]byte(out.UserID), encoded)
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *BBoltStore) GetUserSubscription(_ context.Context, userID string) (*UserSubscription, error) {
	var out UserSubscription
	err := s.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(bucketSubscriptions).Get([]byte(userID))
		if raw == nil {
			return ErrNotFound
		}
		return json.Unmarshal(raw, &out)
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *BBoltStore) RecordUsage(_ context.Context, event UsageEvent) error {
	if event.ID == "" {
		event.ID = uuid.NewString()
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	} else {
		event.Timestamp = event.Timestamp.UTC()
	}
	encoded, errMarshal := json.Marshal(&event)
	if errMarshal != nil {
		return errMarshal
	}
	key := fmt.Sprintf("%020d_%s", event.Timestamp.UnixNano(), event.ID)
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketUsageEvents).Put([]byte(key), encoded)
	})
}

func (s *BBoltStore) GetUserUsageSummary(_ context.Context, userID string, now time.Time) (UsageSummary, error) {
	var summary UsageSummary
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketUsageEvents).ForEach(func(_, v []byte) error {
			var ev UsageEvent
			if errUnmarshal := json.Unmarshal(v, &ev); errUnmarshal != nil {
				return errUnmarshal
			}
			if ev.Scope == APIKeyScopeUser && ev.UserID == userID {
				accumulateSummary(&summary, ev, now)
			}
			return nil
		})
	})
	return summary, err
}

func (s *BBoltStore) GetAPIKeyUsageSummary(_ context.Context, apiKeyID string, now time.Time) (UsageSummary, error) {
	var summary UsageSummary
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketUsageEvents).ForEach(func(_, v []byte) error {
			var ev UsageEvent
			if errUnmarshal := json.Unmarshal(v, &ev); errUnmarshal != nil {
				return errUnmarshal
			}
			if ev.APIKeyID == apiKeyID {
				accumulateSummary(&summary, ev, now)
			}
			return nil
		})
	})
	return summary, err
}

func (s *BBoltStore) GetWorkspaceUsageSummary(_ context.Context, now time.Time) (UsageSummary, error) {
	var summary UsageSummary
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketUsageEvents).ForEach(func(_, v []byte) error {
			var ev UsageEvent
			if errUnmarshal := json.Unmarshal(v, &ev); errUnmarshal != nil {
				return errUnmarshal
			}
			if ev.Scope == APIKeyScopeWorkspace {
				accumulateSummary(&summary, ev, now)
			}
			return nil
		})
	})
	return summary, err
}
