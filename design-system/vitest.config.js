import { storybookTest } from '@storybook/addon-vitest/vitest-plugin';
import { playwright } from '@vitest/browser-playwright';
import { defineConfig } from 'vitest/config';

const executablePath = process.env.CHROME_PATH;

// Exercise the real preview, including its theme decorator and axe checks.
export default defineConfig({
  test: {
    projects: ['light', 'dark'].map(theme => ({
      plugins: [storybookTest({
        initialGlobals: { theme },
      })],
      test: {
        name: 'storybook-' + theme,
        browser: {
          enabled: true,
          headless: true,
          provider: playwright({
            launchOptions: executablePath ? { executablePath } : {},
          }),
          instances: [{ browser: 'chromium' }],
        },
      },
    })),
  },
});
