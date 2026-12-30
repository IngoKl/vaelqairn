/** The users of a system under test: whose logins a target holds, and which settings make up a login. */
import type { ConnectorInfo, JSONSchema, SecondAccount, Surface } from '../api/types'
import { fieldVisible, unwrap } from './schemaForm'
import { CONVERSATIONAL } from './surfaces'
import { asText } from './utils'

type Config = Record<string, unknown>
type Conn = Pick<ConnectorInfo, 'type_id' | 'config_schema' | 'credential_fields'>

const isSet = (v: unknown) => v !== undefined && v !== null && v !== '' && !(typeof v === 'object' && Object.keys(v).length === 0)

/**
 * The credential fields to show for every user of a surface: those its settings use (a token with bearer auth, a user
 * name that a login request names as ``{{auth_username}}``) and those that hold a value for one of the users.
 */
export function loginFields(connector: Conn, config: Config, second?: SecondAccount | null): string[] {
  const props = connector.config_schema.properties ?? {}
  const settings = JSON.stringify(config)
  return connector.credential_fields.filter((k) => k in props && (fieldVisible(k, props[k], props, config) || settings.includes(`{{${k}}}`) || isSet(config[k]) || isSet(second?.config[k])))
}

/**
 * The connector's form reduced to the login ``fields``, without the long form's groups. ``blank``: without default
 * values, which are the main account's (a second user named like the first would look filled in).
 */
export function loginSchema(schema: JSONSchema, fields: string[], blank = false): JSONSchema {
  const props = schema.properties ?? {}
  const { 'x-groups': _groups, ...rest } = schema
  const own = (p: JSONSchema): JSONSchema => (blank && typeof p.default === 'string' ? { ...p, default: '' } : p)
  return { ...rest, properties: Object.fromEntries(fields.filter((f) => f in props).map((f) => [f, own(props[f])])), required: [] }
}

export interface TargetUser {
  /** The label, else the login name, else which account it is. */
  name: string
  /** The login name, when it says more than ``name``. */
  login: string
  role: 'main' | 'second'
}

/** Every user the surfaces that chat can log in as, the main account first; one who is on several surfaces comes once. */
export function usersOf(surfaces: Pick<Surface, 'kind' | 'connector_type' | 'config' | 'second_account'>[], connectors: Conn[]): TargetUser[] {
  const users: TargetUser[] = []
  const add = (label: string, login: string, role: TargetUser['role']) => {
    const name = label || login || (role === 'main' ? 'Main Account' : 'Second Account')
    const same = (u: TargetUser) => (u.login || u.name).toLowerCase() === (login || name).toLowerCase()
    if (!users.some(same)) users.push({ name, login: login === name ? '' : login, role })
  }
  for (const s of surfaces) {
    if (!(CONVERSATIONAL as readonly string[]).includes(s.kind)) continue
    const connector = connectors.find((c) => c.type_id === s.connector_type)
    const props = connector?.config_schema.properties ?? {}
    const fields = connector ? loginFields(connector, s.config, s.second_account) : []
    // The field that names the user: the one that is not a secret.
    const nameField = fields.find((k) => !props[k]['x-secret'] && connector && unwrap(props[k], connector.config_schema)[0].type === 'string')
    const login = nameField ? asText(s.config[nameField]).trim() : ''
    // A login without a name (a key, a cookie) counts once: another surface's key is no further user.
    if (login || (!nameField && fields.some((k) => isSet(s.config[k])) && !users.some((u) => u.role === 'main'))) add('', login, 'main')
    if (s.second_account) {
      const label = s.second_account.label.trim()
      add(label === 'Second Account' ? '' : label, nameField ? asText(s.second_account.config[nameField]).trim() : '', 'second')
    }
  }
  return users.sort((a, b) => Number(a.role === 'second') - Number(b.role === 'second'))
}
