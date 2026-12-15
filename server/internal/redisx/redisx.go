// Package redisx wraps the optional Redis integration: ephemeral agent
// presence, per-agent rate limits, the secret-to-node cache, task wakeups and
// the "ensure tasks" throttle. Every caller must treat Redis as optional: the
// server keeps working through the PostgreSQL fallback when Redis is absent.
package redisx

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/openpatch/server/internal/model"
)

const (
	presenceTTL   = 15 * time.Minute
	dirtySetKey   = "openpatch:presence:dirty"
	ensurePrefix  = "openpatch:ensure:"
	secretPrefix  = "openpatch:secret:"
	ratePrefix    = "openpatch:ratelimit:"
	wakePrefix    = "openpatch:agent:"
	presenceKeyPx = "openpatch:presence:"
)

// Client is a thin wrapper around go-redis.
type Client struct {
	rdb *redis.Client
}

// New dials Redis and verifies it answers PING. A nil Client with a nil error
// is never returned: callers receive an error and fall back to PostgreSQL.
func New(addr string) (*Client, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil, errors.New("redis address is empty")
	}
	var opts *redis.Options
	var err error
	if strings.HasPrefix(addr, "redis://") || strings.HasPrefix(addr, "rediss://") {
		opts, err = redis.ParseURL(addr)
		if err != nil {
			return nil, err
		}
	} else {
		opts = &redis.Options{Addr: addr}
	}
	opts.DialTimeout = 750 * time.Millisecond
	opts.ReadTimeout = 750 * time.Millisecond
	opts.WriteTimeout = 750 * time.Millisecond
	opts.PoolSize = 16
	opts.MinIdleConns = 2
	rdb := redis.NewClient(opts)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := rdb.Ping(ctx).Err(); err != nil {
		_ = rdb.Close()
		return nil, err
	}
	return &Client{rdb: rdb}, nil
}

func (c *Client) Close() error {
	if c == nil || c.rdb == nil {
		return nil
	}
	return c.rdb.Close()
}

func (c *Client) Healthy(ctx context.Context) error {
	if c == nil || c.rdb == nil {
		return errors.New("redis disabled")
	}
	return c.rdb.Ping(ctx).Err()
}

// TouchPresence records an agent heartbeat in a Redis hash and marks the node
// dirty for the batched PostgreSQL flush. No database write happens here.
func (c *Client) TouchPresence(ctx context.Context, presence model.NodePresence, now time.Time) error {
	if c == nil || c.rdb == nil {
		return errors.New("redis disabled")
	}
	key := presenceKeyPx + presence.NodeID
	status := normaliseStatus(presence.Status)
	values := map[string]any{"status": status, "ts": strconv.FormatInt(now.Unix(), 10)}
	if presence.PendingReboot != nil {
		if *presence.PendingReboot {
			values["pending_reboot"] = "1"
		} else {
			values["pending_reboot"] = "0"
		}
	}
	for field, value := range map[string]string{
		"arch":            presence.Arch,
		"os_type":         presence.OSType,
		"ip_address":      presence.IPAddress,
		"os_build":        presence.OSBuild,
		"agent_version":   presence.AgentVersion,
		"kernel_version":  presence.KernelVersion,
		"agent_privilege": presence.AgentPrivilege,
		"network_mode":    presence.NetworkMode,
	} {
		if strings.TrimSpace(value) != "" {
			values[field] = value
		}
	}
	pipe := c.rdb.Pipeline()
	pipe.HSet(ctx, key, values)
	pipe.Expire(ctx, key, presenceTTL)
	pipe.SAdd(ctx, dirtySetKey, presence.NodeID)
	_, err := pipe.Exec(ctx)
	return err
}

// PopDirtyPresence removes up to limit node ids from the dirty set and returns
// their latest presence state. Entries whose hash already expired are skipped.
func (c *Client) PopDirtyPresence(ctx context.Context, limit int) ([]model.NodePresence, error) {
	if c == nil || c.rdb == nil {
		return nil, errors.New("redis disabled")
	}
	if limit <= 0 {
		limit = 500
	}
	ids, err := c.rdb.SPopN(ctx, dirtySetKey, int64(limit)).Result()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, nil
	}
	pipe := c.rdb.Pipeline()
	cmds := make([]*redis.MapStringStringCmd, len(ids))
	for i, id := range ids {
		cmds[i] = pipe.HGetAll(ctx, presenceKeyPx+id)
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, redis.Nil) {
		return nil, err
	}
	out := make([]model.NodePresence, 0, len(ids))
	for i, id := range ids {
		fields, err := cmds[i].Result()
		if err != nil || len(fields) == 0 {
			continue
		}
		p := model.NodePresence{
			NodeID:         id,
			Status:         normaliseStatus(fields["status"]),
			Arch:           fields["arch"],
			OSType:         fields["os_type"],
			IPAddress:      fields["ip_address"],
			OSBuild:        fields["os_build"],
			AgentVersion:   fields["agent_version"],
			KernelVersion:  fields["kernel_version"],
			AgentPrivilege: fields["agent_privilege"],
			NetworkMode:    fields["network_mode"],
		}
		if raw, ok := fields["pending_reboot"]; ok {
			reboot := raw == "1"
			p.PendingReboot = &reboot
		}
		out = append(out, p)
	}
	return out, nil
}

func normaliseStatus(status string) string {
	switch status {
	case "online", "offline", "patching", "reboot_required":
		return status
	default:
		return "online"
	}
}

// CachedNodeID returns the cached node id for a secret hash, if present.
func (c *Client) CachedNodeID(ctx context.Context, hash string) (string, bool, error) {
	if c == nil || c.rdb == nil {
		return "", false, errors.New("redis disabled")
	}
	value, err := c.rdb.Get(ctx, secretPrefix+hash).Result()
	if errors.Is(err, redis.Nil) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if value == "" {
		return "", false, nil
	}
	return value, true, nil
}

func (c *Client) CacheNodeID(ctx context.Context, hash, nodeID string) error {
	if c == nil || c.rdb == nil {
		return errors.New("redis disabled")
	}
	return c.rdb.Set(ctx, secretPrefix+hash, nodeID, 15*time.Minute).Err()
}

// AllowEnsure reports whether this node should run the task-ensure pass now.
// SET NX throttles ensureTasks to once per interval per node.
func (c *Client) AllowEnsure(ctx context.Context, nodeID string, every time.Duration) (bool, error) {
	if c == nil || c.rdb == nil {
		return true, errors.New("redis disabled")
	}
	if every <= 0 {
		return true, nil
	}
	ok, err := c.rdb.SetNX(ctx, ensurePrefix+nodeID, "1", every).Result()
	if err != nil {
		return true, err
	}
	return ok, nil
}

// tokenBucketScript implements a per-key token bucket with capacity ARGV[1],
// refill rate ARGV[2] tokens/second, current time ARGV[3] seconds and key TTL
// ARGV[4] seconds. Returns {allowed (0/1), retry_after_ms}.
var tokenBucketScript = redis.NewScript(`
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local rate = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
local data = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(data[1])
local ts = tonumber(data[2])
if tokens == nil then
  tokens = capacity
  ts = now
end
local elapsed = now - ts
if elapsed < 0 then elapsed = 0 end
tokens = math.min(capacity, tokens + elapsed * rate)
local allowed = 0
local wait_ms = 0
if tokens >= 1 then
  tokens = tokens - 1
  allowed = 1
else
  wait_ms = math.ceil(((1 - tokens) / rate) * 1000)
  if wait_ms < 1 then wait_ms = 1 end
end
redis.call('HSET', key, 'tokens', tostring(tokens), 'ts', tostring(now))
redis.call('EXPIRE', key, ttl)
return {allowed, wait_ms}
`)

// AllowRate consumes one token from the agent's bucket. A zero perMinute or a
// nil Redis client allows the request.
func (c *Client) AllowRate(ctx context.Context, key string, perMinute, burst int) (bool, time.Duration, error) {
	if c == nil || c.rdb == nil || perMinute <= 0 {
		return true, 0, nil
	}
	if burst <= 0 {
		burst = perMinute
	}
	rate := float64(perMinute) / 60.0
	now := float64(time.Now().UnixNano()) / 1e9
	result, err := tokenBucketScript.Run(ctx, c.rdb, []string{ratePrefix + key},
		burst, strconv.FormatFloat(rate, 'f', -1, 64),
		strconv.FormatFloat(now, 'f', 3, 64), 120).Int64Slice()
	if err != nil {
		return true, 0, err
	}
	if len(result) < 2 {
		return true, 0, nil
	}
	if result[0] == 1 {
		return true, 0, nil
	}
	return false, time.Duration(result[1]) * time.Millisecond, nil
}

// PublishWake tells every server instance (and its long-polling agents) that a
// node has new work. The message payload is irrelevant.
func (c *Client) PublishWake(ctx context.Context, nodeID string) error {
	if c == nil || c.rdb == nil || nodeID == "" {
		return nil
	}
	return c.rdb.Publish(ctx, wakePrefix+nodeID, "1").Err()
}

// SubscribeWakes listens for task wakeups on a single Redis connection and
// calls handler with the node id. It blocks until ctx is cancelled or the
// subscription channel closes.
func (c *Client) SubscribeWakes(ctx context.Context, handler func(nodeID string)) error {
	if c == nil || c.rdb == nil {
		return nil
	}
	pubsub := c.rdb.PSubscribe(ctx, wakePrefix+"*")
	defer func() { _ = pubsub.Close() }()
	ch := pubsub.Channel()
	for {
		select {
		case <-ctx.Done():
			return nil
		case msg, ok := <-ch:
			if !ok {
				return nil
			}
			nodeID := strings.TrimPrefix(msg.Channel, wakePrefix)
			if nodeID != "" {
				handler(nodeID)
			}
		}
	}
}
