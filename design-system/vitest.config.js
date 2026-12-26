import { storybookTest } from '@storybook/addon-vitest/vitest-plugin';
import { playwright } from '@vitest/browser-playwright';
import { defineConfig } from 'vitest/config';

const executablePath = process.env.CHROME_PATH;

function browser(contextOptions = {}) {
  return {
    enabled: true,
    headless: true,
    provider: playwright({
      contextOptions,
      launchOptions: executablePath ? { executablePath } : {},
    }),
    instances: [{ browser: 'chromium' }],
  };
}

// Exercise the real preview, including its theme decorator and axe checks.
export default defineConfig({
  test: {
    projects: [...['light', 'dark'].map(theme => ({
      plugins: [storybookTest({
        initialGlobals: { theme },
      })],
      test: {
        name: 'storybook-' + theme,
        browser: browser(),
      },
    })), {
      test: {
        name: 'forced-colors',
        include: ['test/forced-colors.browser.js'],
        browser: browser({ forcedColors: 'active' }),
      },
    }],
  },
});
