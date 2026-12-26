// Keep the published examples idle. Vitest and explicit browser checks run the full play function.
export function interaction(run) {
  return async context => {
    if (!import.meta.env.PROD || new URLSearchParams(location.search).get('runInteractions') === '1') {
      await run(context);
    }
    context.canvasElement.dataset.interactionReady = context.id;
  };
}
