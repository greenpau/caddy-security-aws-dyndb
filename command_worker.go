package dynamodb

import (
	"context"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/caddyserver/caddy/v2"
	dbmail "github.com/greenpau/go-authcrunch-aws-dyndb/messaging"
	"github.com/greenpau/go-authcrunch/pkg/credentials"
	"github.com/greenpau/go-authcrunch/pkg/messaging"
	"github.com/spf13/cobra"
)

type workerBackend func(context.Context, *dbmail.Config, *messaging.EmailProvider, *credentials.GenericCredential) error

func runSMTPWorker(ctx context.Context, config *dbmail.Config, delivery *messaging.EmailProvider, auth *credentials.GenericCredential) error {
	return runSMTPWorkerWith(ctx, config, delivery, auth, dbmail.New, func(ctx context.Context, outbox *dbmail.Outbox, transport *messaging.EmailProvider, auth *credentials.GenericCredential) (io.Closer, error) {
		return dbmail.StartSMTPWorkerContext(ctx, outbox, transport, auth, caddy.Log())
	})
}

func runSMTPWorkerWith(ctx context.Context, config *dbmail.Config, delivery *messaging.EmailProvider, auth *credentials.GenericCredential,
	open func(context.Context, *dbmail.Config) (*dbmail.Outbox, error),
	start func(context.Context, *dbmail.Outbox, *messaging.EmailProvider, *credentials.GenericCredential) (io.Closer, error),
) error {
	outbox, err := open(ctx, config)
	if err != nil {
		return err
	}
	defer outbox.Close()
	if err := ctx.Err(); err != nil {
		return err
	}
	worker, err := start(ctx, outbox, delivery, auth)
	if err != nil {
		return err
	}
	<-ctx.Done()
	return worker.Close()
}

func workerCommand(db *connection, run workerBackend) *cobra.Command {
	delivery := messaging.EmailProvider{Name: "dynamodb-outbox", Protocol: "smtps"}
	cmd := &cobra.Command{
		Use: "smtp-worker", Short: "Deliver a DynamoDB outbox until interrupted", Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			transport := delivery
			var auth *credentials.GenericCredential
			if !transport.Passwordless {
				transport.Credentials = "dynamodb-smtp"
				auth = &credentials.GenericCredential{
					Name: transport.Credentials, Username: os.Getenv("DYNAMODB_SMTP_USERNAME"), Password: os.Getenv("DYNAMODB_SMTP_PASSWORD"),
				}
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return run(ctx, &dbmail.Config{DynamoDB: db.Config, Name: db.name}, &transport, auth)
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&delivery.Address, "address", "", "SMTP server host and port")
	flags.StringVar(&delivery.Protocol, "protocol", delivery.Protocol, "smtps, or smtp for a loopback relay")
	flags.StringVar(&delivery.SenderEmail, "sender", "", "Sender email address")
	flags.StringVar(&delivery.SenderName, "sender-name", "", "Sender display name")
	flags.StringSliceVar(&delivery.BlindCarbonCopy, "bcc", nil, "Comma-separated BCC addresses")
	flags.BoolVar(&delivery.Passwordless, "passwordless", false, "Use a relay that does not require SMTP authentication")
	return cmd
}
