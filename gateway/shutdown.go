package gateway

import (
	"context"
	"time"
)

// Bifrost runs its full shutdown only inside Start's signal handler. Embedders
// never call Start, so close the resources it exposes in dependency order.
func (g *Gateway) stopEmbeddedServer() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s := g.srv
	s.IntegrationHandler.Close()
	if s.WebSocketHandler != nil {
		s.WebSocketHandler.CloseAllClients()
	}
	var err error
	if s.Server != nil {
		err = s.Server.ShutdownWithContext(ctx)
	}
	if s.WarpHandler != nil {
		s.WarpHandler.Shutdown()
	}
	s.CloseAgentGateway()
	if s.Client != nil {
		s.Client.Shutdown()
	}
	g.bootMCPWG.Wait()
	g.stopWorkers(ctx)
	if s.Config != nil {
		s.Config.Close(ctx)
	}
	return err
}

func (g *Gateway) stopWorkers(ctx context.Context) {
	s := g.srv
	if s.LogsCleaner != nil {
		s.LogsCleaner.StopCleanupRoutine()
	}
	if s.AsyncJobCleaner != nil {
		s.AsyncJobCleaner.StopCleanupRoutine()
	}
	if s.WebhookDispatcher != nil {
		s.WebhookDispatcher.Stop()
	}
	if s.WSTicketStore != nil {
		s.WSTicketStore.Stop()
	}
	if s.TempTokenSweepWorker != nil {
		s.TempTokenSweepWorker.Stop()
	}
	if s.ClientGatewayHandler != nil {
		s.ClientGatewayHandler.Close(ctx)
	}
	if s.GovernanceHandler != nil {
		s.GovernanceHandler.StopExpiryCleanupScheduler()
	}
	if s.SidekiqDispatcherStop != nil {
		s.SidekiqDispatcherStop()
	}
	if s.SidekiqRunner != nil {
		s.SidekiqRunner.Shutdown()
	}
}
