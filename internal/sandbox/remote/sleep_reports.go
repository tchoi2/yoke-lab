package remote

// SleepReports reports what the connected driver's handshake says it can tell
// Zone 1 about node cost and demotion support: reports_placement (a placement
// key on every sleep response), reports_held_cost (held memory and disk bytes),
// demote_without_resume (whether a suspended sandbox can be lowered a tier
// without being resumed), and demotion_fence (whether sandbox.suspend enforces
// expected_filesystem_generation_id and refuses running or mismatched sandboxes
// with STATE_LOST). All four are false before a handshake or when the driver
// advertises no sleep tiers.
func (p *Provider) SleepReports() (placement, heldCost, demote, demotionFence bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.handshake == nil || p.handshake.Capabilities.SleepTiers == nil {
		return false, false, false, false
	}
	c := p.handshake.Capabilities.SleepTiers
	return c.ReportsPlacement, c.ReportsHeldCost, c.DemoteWithoutResume, c.DemotionFence
}
