const { buildSchema, graphql } = require('graphql')
const { createServer } = require('node:http')
const { readFileSync } = require('node:fs')

// The Federation directives are interpreted by composition.
const schema = buildSchema(readFileSync(__dirname + '/subgraph.graphql', 'utf8'), {
  assumeValidSDL: true
})

function subgraph(onRequest = () => {}) {
  const rootValue = {
    ping: () => 'pong',
    search: () => 'result',
    viewer: () => ({ email: 'demo@example.com' }),
    product: ({ id }) => ({ id }),
    lookup: ({ input }) => input.userId,
    submit: () => true,
    login: ({ password }) => {
      if (password !== 'secret') throw new Error('Invalid credentials')
      return true
    }
  }
  return createServer(async (req, res) => {
    try {
      const chunks = []
      for await (const chunk of req) chunks.push(chunk)
      const { query, operationName, variables } = JSON.parse(Buffer.concat(chunks))
      await onRequest(query)
      const result = await graphql({ schema, source: query, operationName, variableValues: variables, rootValue })
      res.setHeader('content-type', 'application/json')
      res.end(JSON.stringify(result))
    } catch {
      res.writeHead(400).end()
    }
  })
}

if (require.main === module) {
  subgraph().listen(4101, '127.0.0.1', () => console.log('Demo subgraph listening on 127.0.0.1:4101'))
}
module.exports = subgraph
