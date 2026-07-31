package service_test

import (
	"context"
	"errors"
	"testing"

	"gorm.io/gorm"

	"security-hub/internal/auth"
	"security-hub/internal/config"
	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/service"
)

// CLAUDE.md 6.3 demands the privilege-escalation rules be explicit checks rather than emergent
// properties of the permission matrix. These tests are the counterpart: they exercise the rules
// through the service, where the matrix, the self-role guard and the last-owner guard all combine.

func testAuthConfig() config.AuthConfig {
	return config.AuthConfig{PasswordMinLength: 12, PasswordMaxLength: 256}
}

func newUserService(t *testing.T) (*gorm.DB, *service.UserService) {
	t.Helper()
	db := newServiceDB(t)
	return db, service.NewUserService(newDeps(t, db), testAuthConfig())
}

// seedOwner creates the bootstrap owner directly, the way /setup/bootstrap would.
func seedOwner(t *testing.T, db *gorm.DB) models.User {
	t.Helper()
	hash, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	owner := models.User{
		Username: "owner", Role: models.RoleOwner, Status: models.UserActive,
		PasswordHash: hash, PasswordAlgo: auth.PasswordAlgoArgon2id,
		PasswordChangedAt: nowForTest(),
	}
	if err := repository.CreateUser(db, &owner); err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	return owner
}

func ownerActor(u models.User) auth.Actor {
	id := u.ID
	return auth.Actor{UserID: &id, Username: u.Username, Role: string(u.Role)}
}

// TestOwnerCanCreateEveryRole is the regression test for a real defect: Create passed an empty
// string as the target's *current* role, which failed CanManage's validity check and made every
// user creation a 403 — including an owner creating a viewer. It was invisible to the unit tests
// and surfaced on the first curl through the running API.
func TestOwnerCanCreateEveryRole(t *testing.T) {
	db, svc := newUserService(t)
	owner := seedOwner(t, db)
	ctx := context.Background()

	for _, role := range []models.Role{models.RoleAdmin, models.RoleOperator, models.RoleViewer} {
		t.Run(string(role), func(t *testing.T) {
			user, err := svc.Create(ctx, service.CreateUserRequest{
				Username: "user-" + string(role), Role: role,
				Password: "another long passphrase here",
				Actor:    ownerActor(owner), ActorRole: models.RoleOwner,
			})
			if err != nil {
				t.Fatalf("owner could not create a %s: %v", role, err)
			}
			if user.Role != role {
				t.Errorf("Role = %q, want %q", user.Role, role)
			}
			// A password chosen by someone else is a shared secret until its owner replaces it.
			if !user.MustChangePassword {
				t.Error("MustChangePassword is false; an administrator-set password should force a change")
			}
		})
	}
}

// TestAdminCannotCreatePeersOrOwners is CLAUDE.md 6.3's warning footnote: an admin may create
// operator and viewer accounts, never an owner or another admin.
func TestAdminCannotCreatePeersOrOwners(t *testing.T) {
	db, svc := newUserService(t)
	owner := seedOwner(t, db)
	ctx := context.Background()

	allowed := []models.Role{models.RoleOperator, models.RoleViewer}
	for _, role := range allowed {
		if _, err := svc.Create(ctx, service.CreateUserRequest{
			Username: "ok-" + string(role), Role: role,
			Password: "another long passphrase here",
			Actor:    ownerActor(owner), ActorRole: models.RoleAdmin,
		}); err != nil {
			t.Errorf("admin could not create a %s: %v", role, err)
		}
	}

	for _, role := range []models.Role{models.RoleOwner, models.RoleAdmin} {
		_, err := svc.Create(ctx, service.CreateUserRequest{
			Username: "bad-" + string(role), Role: role,
			Password: "another long passphrase here",
			Actor:    ownerActor(owner), ActorRole: models.RoleAdmin,
		})
		if err == nil {
			t.Errorf("an admin was allowed to create a %s", role)
		}
	}
}

// TestLastOwnerIsProtected. Nothing in CLAUDE.md forbids removing the last owner, but doing so
// would leave the appliance permanently unadministrable — the same failure mode 6.2 rejects when
// it insists lockouts must auto-expire (DECISIONS.md A27).
func TestLastOwnerIsProtected(t *testing.T) {
	db, svc := newUserService(t)
	owner := seedOwner(t, db)
	ctx := context.Background()

	// A second owner exists to act, so the refusal is about the last *owner*, not about self-action.
	other, err := svc.Create(ctx, service.CreateUserRequest{
		Username: "admin1", Role: models.RoleAdmin,
		Password: "another long passphrase here",
		Actor:    ownerActor(owner), ActorRole: models.RoleOwner,
	})
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	adminActor := auth.Actor{UserID: &other.ID, Username: other.Username, Role: string(other.Role)}

	t.Run("cannot be demoted", func(t *testing.T) {
		role := models.RoleViewer
		_, err := svc.Update(ctx, owner.ID, service.UpdateUserRequest{
			Role: &role, Actor: adminActor, ActorRole: models.RoleOwner,
		})
		if !errors.Is(err, auth.ErrLastOwner) {
			t.Errorf("got %v, want ErrLastOwner", err)
		}
	})

	t.Run("cannot be disabled", func(t *testing.T) {
		if err := svc.Disable(ctx, owner.ID, adminActor, models.RoleOwner); !errors.Is(err, auth.ErrLastOwner) {
			t.Errorf("got %v, want ErrLastOwner", err)
		}
	})

	t.Run("cannot be deleted", func(t *testing.T) {
		if err := svc.Delete(ctx, owner.ID, adminActor, models.RoleOwner); !errors.Is(err, auth.ErrLastOwner) {
			t.Errorf("got %v, want ErrLastOwner", err)
		}
	})
}

// TestCannotChangeOwnRole closes the most direct escalation path.
func TestCannotChangeOwnRole(t *testing.T) {
	db, svc := newUserService(t)
	owner := seedOwner(t, db)
	ctx := context.Background()

	operator, err := svc.Create(ctx, service.CreateUserRequest{
		Username: "operator1", Role: models.RoleOperator,
		Password: "another long passphrase here",
		Actor:    ownerActor(owner), ActorRole: models.RoleOwner,
	})
	if err != nil {
		t.Fatalf("create operator: %v", err)
	}

	selfActor := auth.Actor{UserID: &operator.ID, Username: operator.Username, Role: string(operator.Role)}
	target := models.RoleOwner
	_, err = svc.Update(ctx, operator.ID, service.UpdateUserRequest{
		Role: &target, Actor: selfActor, ActorRole: models.RoleOperator,
	})
	if err == nil {
		t.Fatal("an operator promoted themselves to owner")
	}
}

// TestRoleChangeRevokesSessions: the user's authority just changed, so a session carrying the old
// one must not survive (CLAUDE.md 6.2).
func TestRoleChangeRevokesSessions(t *testing.T) {
	db, svc := newUserService(t)
	owner := seedOwner(t, db)
	ctx := context.Background()

	viewer, err := svc.Create(ctx, service.CreateUserRequest{
		Username: "viewer1", Role: models.RoleViewer,
		Password: "another long passphrase here",
		Actor:    ownerActor(owner), ActorRole: models.RoleOwner,
	})
	if err != nil {
		t.Fatalf("create viewer: %v", err)
	}

	sessions := auth.NewSessionManager(testSecrets(), 30, 12)
	issued, err := sessions.Issue(ctx, viewer.ID, "10.0.10.9", "test")
	if err != nil {
		t.Fatalf("issue session: %v", err)
	}
	if err := repository.CreateSession(db, &issued.Session); err != nil {
		t.Fatalf("store session: %v", err)
	}

	role := models.RoleOperator
	if _, err := svc.Update(ctx, viewer.ID, service.UpdateUserRequest{
		Role: &role, Actor: ownerActor(owner), ActorRole: models.RoleOwner,
	}); err != nil {
		t.Fatalf("promote: %v", err)
	}

	reloaded, err := repository.GetSession(db, issued.Session.ID)
	if err != nil {
		t.Fatalf("reload session: %v", err)
	}
	if reloaded.RevokedAt == nil {
		t.Error("the session survived a role change and still carries the old authority")
	}
}

// TestDeleteFreesTheUsername pins DECISIONS.md A9. The unique index survives a soft delete, so a
// tombstone would permanently reserve the name.
func TestDeleteFreesTheUsername(t *testing.T) {
	db, svc := newUserService(t)
	owner := seedOwner(t, db)
	ctx := context.Background()

	first, err := svc.Create(ctx, service.CreateUserRequest{
		Username: "recycled", Role: models.RoleViewer,
		Password: "another long passphrase here",
		Actor:    ownerActor(owner), ActorRole: models.RoleOwner,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := svc.Delete(ctx, first.ID, ownerActor(owner), models.RoleOwner); err != nil {
		t.Fatalf("delete: %v", err)
	}

	if _, err := svc.Create(ctx, service.CreateUserRequest{
		Username: "recycled", Role: models.RoleViewer,
		Password: "another long passphrase here",
		Actor:    ownerActor(owner), ActorRole: models.RoleOwner,
	}); err != nil {
		t.Fatalf("the username was not released by deletion: %v", err)
	}
}

// TestCannotDeleteSelf: an administrator removing their own account is almost always a mistake,
// and on a single-owner appliance it is unrecoverable.
func TestCannotDeleteSelf(t *testing.T) {
	db, svc := newUserService(t)
	owner := seedOwner(t, db)

	if err := svc.Delete(context.Background(), owner.ID, ownerActor(owner), models.RoleOwner); !errors.Is(err, service.ErrSelfDelete) {
		t.Errorf("got %v, want ErrSelfDelete", err)
	}
}
