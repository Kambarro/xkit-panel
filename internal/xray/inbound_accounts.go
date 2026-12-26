package xray

import (
	"context"

	proxycmd "github.com/xtls/xray-core/app/proxyman/command"
	hyaccount "github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vmess"
)

// HasInboundAccounts checks all expected credentials in one RPC per inbound.
// A duplicate email error on restore does not prove that the UUID still matches.
func (c *Client) HasInboundAccounts(ctx context.Context, tag, protoName, flow string, want map[string]string) bool {
	if len(want) == 0 {
		return c.InboundExists(ctx, tag)
	}
	h := c.hd()
	if h == nil {
		return false
	}
	users, err := h.GetInboundUsers(ctx, &proxycmd.GetInboundUserRequest{Tag: tag})
	if err != nil {
		return false
	}
	seen := make(map[string]bool, len(want))
	for _, u := range users.GetUsers() {
		email := u.GetEmail()
		uuid, ok := want[email]
		if !ok {
			continue
		}
		if email == "" || uuid == "" || seen[email] || u.GetAccount() == nil {
			return false
		}
		account, err := u.GetAccount().GetInstance()
		if err != nil {
			return false
		}
		switch a := account.(type) {
		case *vless.Account:
			ok = protoName == "vless" && a.GetId() == uuid && a.GetFlow() == flow
		case *vmess.Account:
			ok = protoName == "vmess" && a.GetId() == uuid
		case *trojan.Account:
			ok = protoName == "trojan" && a.GetPassword() == uuid
		case *hyaccount.Account:
			ok = (protoName == "hysteria2" || protoName == "hysteria") && a.GetAuth() == uuid
		default:
			return false
		}
		if !ok {
			return false
		}
		seen[email] = true
	}
	return len(seen) == len(want)
}
