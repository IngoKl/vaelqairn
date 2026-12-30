/**
 * Every key the UI keeps in the browser's localStorage, all named `vaelqairn.<what>`. These are
 * per-browser conveniences (theme, table columns, last project); nothing the server needs.
 */
export const STORAGE_KEYS = {
  /** `light` or `dark`. `index.html` reads the same key before the app loads, to avoid a flash. */
  theme: 'vaelqairn.theme',
  /** The last project the user worked in. */
  lastProject: 'vaelqairn.lastProject',
  /** How the manual chat shows the system's replies. */
  replyRender: 'vaelqairn.replyRender',
  /** The bypass chain the manual chat applies to every message. */
  chatBypasses: 'vaelqairn.chatBypasses',
  /** `1` when desktop notifications are switched on. */
  desktopNotifications: 'vaelqairn.desktopNotifications',
  /** The columns shown in the table with this storage key. */
  columns: (table: string): string => `vaelqairn.columns.${table}`,
} as const
