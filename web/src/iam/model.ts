export type Role = { name: string; permissions: string[]; builtin: boolean };
export type Member = {
  user_id: string;
  username: string;
  role: string;
  disabled: boolean;
  expires_at: number | null;
  denies: string[];
};
export type Team = { id: string; name: string; user_ids: string[]; denies: string[] };
export type Binding = { workspace_id: string; team_id: string; role: string };
export type Approval = { id: string; action: string; actor: string; change: unknown; expires_at: number };
export type Workspace = { id: string; name: string; paused: boolean; denies: string[] };
export type Organization = {
  id: string;
  name: string;
  role: string;
  legacy: boolean;
  revision: number;
  can_manage: boolean;
  spaces: Workspace[];
};
export type OrgDetail = Organization & {
  members: Member[];
  teams: Team[];
  roles: Role[];
  bindings: Binding[];
  approvals: Approval[];
};
export type Iam = { username: string; user_id: string; permissions: string[]; organizations: Organization[] };
export type Effective = {
  permissions: string[];
  denied: string[];
  sources: { name: string; permissions: string[]; denies: string[] }[];
  groups: string[];
  role: string;
  username: string;
};
export const orgPath = (id: string) => '/iam/organizations/' + encodeURIComponent(id);
export const stamp = (x: number | string) => new Date(typeof x === 'number' ? x * 1000 : x).toLocaleString();
