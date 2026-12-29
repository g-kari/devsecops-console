package web

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// SeederCreateRequest matches the verified Seeder request intake schema.
// This is not a transport or an authorization claim.
type SeederCreateRequest struct {
	ProjectID   string `json:"projectId"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Priority    string `json:"priority"`
}

// SeederRequestClient represents a previously authorized request.write
// client for the user-selected Seeder project. It must not auto-retry the
// non-idempotent create-request operation.
type SeederRequestClient interface {
	CreateRequest(context.Context, SeederCreateRequest) (requestID string, err error)
}

// NewSeederFeedbackSender maps confirmed feedback to the Seeder request
// intake, where the recipient can review and convert it to an improvement
// task. An official authenticated transport must be supplied by the host;
// this constructor does not connect, log in, or acquire a credential.
func NewSeederFeedbackSender(client SeederRequestClient, projectID string) (FeedbackSender, error) {
	projectID = strings.TrimSpace(projectID)
	if client == nil || projectID == "" {
		return nil, errors.New("seeder request client and project must be configured")
	}
	return &seederFeedbackSender{client: client, projectID: projectID}, nil
}

type seederFeedbackSender struct {
	client    SeederRequestClient
	projectID string
}

// feedbackCapabilityCheckSupported describes whether the adapter can actually
// confirm the intake capability, rather than only accept a local preview.
// It performs no I/O and does not change the existing send contract.
func (s *seederFeedbackSender) feedbackCapabilityCheckSupported() bool {
	_, ok := s.client.(interface{ CheckRequestCapability(context.Context) error })
	return ok
}

func (s *seederFeedbackSender) CheckFeedbackCapability(ctx context.Context) error {
	if client, ok := s.client.(interface{ CheckRequestCapability(context.Context) error }); ok {
		return client.CheckRequestCapability(ctx)
	}
	return nil
}

func (s *seederFeedbackSender) SubmitFeedback(ctx context.Context, f FeedbackSubmission) (string, error) {
	// All free text is rendered as literal Markdown rather than a rich-text
	// instruction or embedded resource. No image, system logs, or identity.
	return s.client.CreateRequest(ctx, SeederCreateRequest{
		ProjectID:   s.projectID,
		Title:       f.Title,
		Description: fmt.Sprintf("分類: %s\n\n使いやすさ: %s / 5\n\n確認ID: %s\n\n詳細:\n\n%s", f.Category, f.Rating, f.RequestID, feedbackMarkdownLiteral(f.Description)),
		Priority:    "medium",
	})
}

func feedbackMarkdownLiteral(value string) string {
	return strings.NewReplacer("\\", "\\\\", "*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]", "(", "\\(", ")", "\\)", "<", "&lt;", ">", "&gt;", "&", "&amp;", "`", "\\`", "#", "\\#", "!", "\\!", "|", "\\|").Replace(value)
}
