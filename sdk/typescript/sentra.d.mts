export interface Organization {
  id: string;
  name: string;
  teams: Record<string, {name: string; projects: Record<string, string>}>;
}
export interface Asset { id: string; kind: string; reference: string }
export interface Scan { id: string; asset: string; actor: string; recorded_at: string }
export interface Finding {
  position: number; kind: string; rule: string; path: string;
  locator?: string; severity: string; risk?: number; waiver?: string;
}
export interface Page<T, Cursor> { items: T[]; next: Cursor }
export type TLSCredentials = {ca: string | Buffer; cert: string | Buffer; key: string | Buffer};
export class SentraClient {
  constructor(origin: string, token: string, credentials: TLSCredentials);
  organization(): Promise<Organization>;
  assets(team: string, project: string, after?: string): Promise<Page<Asset, string>>;
  scans(team: string, project: string, asset: string, after?: string): Promise<Page<Scan, string>>;
  upload(team: string, project: string, asset: string, report: Buffer, proof?: Buffer): Promise<{id: string}>;
  findings(team: string, project: string, asset: string, scan: string, kind?: string, after?: number): Promise<Page<Finding, number>>;
}
