import { fileURLToPath } from 'node:url';
import members from '../stories/members-plugin.js';

const project = fileURLToPath(new URL('../', import.meta.url));
const layout = fileURLToPath(new URL('../../internal/web/templates/layout.html', import.meta.url));

/** @type {import('@storybook/html-vite').StorybookConfig} */
export default {
  framework: '@storybook/html-vite',
  stories: ['../stories/Guide.stories.js', '../stories/Foundations.stories.js', '../stories/**/*.stories.js'],
  addons: ['@storybook/addon-a11y', '@storybook/addon-vitest'],
  core: {
    disableTelemetry: true,
    disableWhatsNewNotifications: true,
  },
  viteFinal(config) {
    config.plugins = [...(config.plugins ?? []), members];
    if (config.server) {
      config.server.fs = { ...config.server.fs, strict: true, allow: [project, layout, fileURLToPath(new URL('../../DESIGN.md', import.meta.url))] };
    }
    return config;
  },
};
