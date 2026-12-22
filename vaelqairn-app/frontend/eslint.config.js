// ESLint flat config: type-aware typescript-eslint rules, the React Hooks rules (including the React
// Compiler checks) and jsx-a11y for accessible markup.
import js from '@eslint/js'
import { defineConfig, globalIgnores } from 'eslint/config'
import jsxA11y from 'eslint-plugin-jsx-a11y'
import reactHooks from 'eslint-plugin-react-hooks'
import globals from 'globals'
import tseslint from 'typescript-eslint'

export default defineConfig([
  globalIgnores(['node_modules', 'dist']),
  {
    files: ['**/*.{ts,tsx,js}'],
    extends: [js.configs.recommended, tseslint.configs.strictTypeChecked, tseslint.configs.stylisticTypeChecked],
    languageOptions: {
      ecmaVersion: 2023,
      parserOptions: {
        project: ['./tsconfig.json', './tsconfig.node.json'],
        tsconfigRootDir: import.meta.dirname,
      },
    },
    rules: {
      // API payloads and stored run summaries are typed as the current backend writes them, but runs
      // recorded by older versions miss fields: the defensive `?.` and `??` fallbacks stay.
      '@typescript-eslint/no-unnecessary-condition': 'off',
      // `value || 'fallback'` deliberately replaces empty strings too.
      '@typescript-eslint/prefer-nullish-coalescing': ['error', { ignorePrimitives: { string: true, boolean: true } }],
      // `onClick={() => setOpen(false)}` is idiomatic React; flag only void values used as expressions.
      '@typescript-eslint/no-confusing-void-expression': ['error', { ignoreArrowShorthand: true }],
      // Numbers in template strings (`${count} runs`) read as intended; other non-strings stay errors.
      '@typescript-eslint/restrict-template-expressions': ['error', { allowNumber: true }],
      // Async handlers on JSX attributes are fine: React ignores the returned promise.
      '@typescript-eslint/no-misused-promises': ['error', { checksVoidReturn: { attributes: false } }],
      // Same convention as `noUnusedLocals`: a leading underscore marks a deliberately unused binding.
      '@typescript-eslint/no-unused-vars': [
        'error',
        { argsIgnorePattern: '^_', varsIgnorePattern: '^_', caughtErrorsIgnorePattern: '^_', ignoreRestSiblings: true },
      ],
      // Cache invalidation and navigation are fire-and-forget: neither promise rejects.
      '@typescript-eslint/no-floating-promises': [
        'error',
        {
          allowForKnownSafeCalls: [
            { from: 'package', package: '@tanstack/query-core', name: 'invalidateQueries' },
            { from: 'package', package: 'react-router', name: 'NavigateFunction' },
          ],
        },
      ],
    },
  },
  {
    files: ['src/**/*.{ts,tsx}'],
    extends: [reactHooks.configs.flat.recommended, jsxA11y.flatConfigs.recommended],
    languageOptions: { globals: globals.browser },
    rules: {
      // Dialogs and inline editors focus their first field when the user opens them, as intended.
      'jsx-a11y/no-autofocus': 'off',
      // `role` on our own components (chat bubbles) is a prop, not an ARIA role.
      'jsx-a11y/aria-role': ['error', { ignoreNonDOM: true }],
    },
  },
  {
    // In a test, `!` on a value the test just produced fails the test if it is missing, as it should.
    files: ['src/**/*.test.{ts,tsx}'],
    rules: { '@typescript-eslint/no-non-null-assertion': 'off' },
  },
  {
    files: ['*.{js,ts}'],
    languageOptions: { globals: globals.node },
  },
  {
    // This config file is plain JavaScript without types of its own.
    files: ['*.js'],
    extends: [tseslint.configs.disableTypeChecked],
  },
])
