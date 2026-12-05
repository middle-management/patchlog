package client

// SignOut forgets what the client holds for its grant (TOOLS §11
// Sign-out and account switch): the epoch, namespace, resource and view
// keys of its Keys cache (shared with With copies, so theirs too), the
// views its grants were given (auto.go), and GET /. The encryption levels
// it has learnt (levels.go) are kept: they only ever raise what is
// required of a server. The client holds no edge-grant cookie to
// withdraw. Use it before giving the client to another user, with
// With(WithBearer(...)).
func (c *Client) SignOut() {
	if c.keys != nil {
		c.keys.Forget()
	}
	if c.views != nil {
		c.views.mu.Lock()
		c.views.m = map[string]*viewSlot{}
		c.views.mu.Unlock()
	}
	c.rootMu.Lock()
	c.root = nil
	c.rootMu.Unlock()
}

// Forget drops every key the cache holds, keeping its recipient key pair.
func (k *Keys) Forget() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.epoch, k.nsKeys, k.res, k.sub, k.view = map[string][]byte{}, map[string][]byte{}, map[string][]byte{}, map[string][]byte{}, map[string][]byte{}
	k.noView, k.bound, k.gave, k.asked = map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
}

// Len is the number of keys the cache holds.
func (k *Keys) Len() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.epoch) + len(k.nsKeys) + len(k.res) + len(k.sub) + len(k.view)
}
