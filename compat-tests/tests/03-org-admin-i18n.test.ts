import { describe, expect, test } from "bun:test";
import { email, password, required, useServer } from "../src/harness";

describe("organizations, admin and localization", () => {
  const server = useServer();

  test("create a team, accept an invitation, enforce permissions and remove the member", async () => {
    const owner = server().client();
    const member = server().client();
    await owner.signUp();
    const address = "bob@example.com";
    const { user } = await member.signUp(address);
    const org = await owner.post("/organization/create", { name: "Acme", slug: "acme" });
    const organizationId = required(org.id, "organization ID");
    const query = "?" + new URLSearchParams({ organizationId });
    const team = await owner.post("/organization/create-team", { organizationId, name: "Product" });
    const teamId = required(team.id, "team ID");
    const invitation = await owner.post("/organization/invite-member", {
      organizationId, teamId, email: address, role: "member",
    });
    const message = await server().message("org-invitation", address);
    const invitationId = required(message.token, "invitation ID");
    expect(invitationId).toBe(invitation.id);
    const accepted = await member.post("/organization/accept-invitation", { invitationId });
    expect(accepted.member.userId).toBe(user.id);
    const full = await member.get("/organization/get-full-organization" + query);
    expect(full.id).toBe(organizationId);
    expect(full.teams).toContainEqual(expect.objectContaining({ id: teamId, name: "Product" }));

    const list = () => owner.get("/organization/list-members" + query);
    const { members, total } = await list();
    expect(total).toBe(2);
    const bob = members.find((m: { userId: string }) => m.userId === user.id);
    expect(bob.role).toBe("member");
    const denied = await member.post("/organization/delete", { organizationId }, 403);
    expect(denied.code).toBe("YOU_ARE_NOT_ALLOWED_TO_DELETE_THIS_ORGANIZATION");
    const promoted = await owner.post("/organization/update-member-role", {
      organizationId, memberId: bob.id, role: "admin",
    });
    expect(promoted.role).toBe("admin");
    await member.post("/organization/delete", { organizationId }, 403);
    await owner.post("/organization/remove-member", { organizationId, memberIdOrEmail: bob.id });
    expect((await list()).total).toBe(1);
    await owner.post("/organization/delete", { organizationId });
    expect(await owner.get("/organization/list")).toEqual([]);
  });

  test("admin creation, banning and unbanning, impersonation and restoration", async () => {
    const { user } = await server().client().signUp();
    expect(await server().promoteAdmin({ email })).toBe(user.id);
    const admin = server().client();
    await admin.signIn();
    const address = "managed@example.com";
    const created = await admin.post("/admin/create-user", { email: address, password, name: "Managed", role: "user" });
    const userId = required(created.user.id, "managed user ID");
    const { users } = await admin.get("/admin/list-users");
    expect(users).toContainEqual(expect.objectContaining({ id: userId, email: address }));

    const managed = server().client();
    await managed.signIn(address);
    expect((await admin.post("/admin/ban-user", { userId, banReason: "Wire test" })).user.banned).toBe(true);
    expect(await managed.get("/get-session?disableCookieCache=true")).toBeNull();
    expect((await managed.signIn(address, password, 403)).code).toBe("BANNED_USER");
    await admin.post("/admin/unban-user", { userId });
    expect((await managed.signIn(address)).user.id).toBe(userId);

    await admin.post("/admin/impersonate-user", { userId });
    expect(await admin.session()).toMatchObject({ user: { id: userId }, session: { impersonatedBy: user.id } });
    await admin.post("/admin/stop-impersonating");
    expect((await admin.session()).user.id).toBe(user.id);
  });

  // Exact upstream INVALID_EMAIL_OR_PASSWORD translations.
  for (const [language, message] of Object.entries({
    es: "Correo electrónico o contraseña inválidos",
    fr: "Email ou mot de passe invalide",
    ja: "メールアドレスまたはパスワードが無効です",
    de: "Ungültige E-Mail-Adresse oder Passwort",
  })) {
    test("Accept-Language " + language + " preserves the original sign-in error", async () => {
      const error = await server().client().post("/sign-in/email", { email, password }, 401, {
        "Accept-Language": language,
      });
      expect(error).toMatchObject({ code: "INVALID_EMAIL_OR_PASSWORD", message, originalMessage: "Invalid email or password" });
    });
  }
});
