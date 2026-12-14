const port = 43221

process.env.NODE_CONFIG = JSON.stringify({
  application: {
    chatBot: {
      llmApiUrl: `http://127.0.0.1:${port}/v1`,
      llmMaxRetries: 0
    }
  }
})

export const catalogInjectionLlmPort = port
