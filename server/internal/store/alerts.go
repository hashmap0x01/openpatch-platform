package store

// AlertSink receives fleet events that operators can subscribe to. The API
// installs a webhook dispatcher after construction; the store stays free of
// HTTP concerns.
type AlertSink func(event, subject string, payload map[string]any)

// SetAlertSink installs the outbound alert callback. It is safe to call while
// agents are reporting tasks.
func (s *Store) SetAlertSink(sink AlertSink) {
	s.alertsMu.Lock()
	s.alerts = sink
	s.alertsMu.Unlock()
}

func (s *Store) emitAlert(event, subject string, payload map[string]any) {
	s.alertsMu.RLock()
	sink := s.alerts
	s.alertsMu.RUnlock()
	if sink != nil {
		sink(event, subject, payload)
	}
}
