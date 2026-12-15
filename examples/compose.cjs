const { composeServices } = require('@theguild/federation-composition')
const { parse } = require('graphql')
const fs = require('node:fs')

const result = composeServices([{
  name: 'demo',
  typeDefs: parse(fs.readFileSync(__dirname + '/subgraph.graphql', 'utf8')),
  url: 'http://127.0.0.1:4101/graphql'
}])
if (result.errors) throw new AggregateError(result.errors)
const path = __dirname + '/supergraph.graphql'
const sdl = result.supergraphSdl + '\n'
if (process.argv.includes('--check')) {
  if (fs.readFileSync(path, 'utf8') !== sdl) {
    throw new Error('Supergraph is stale. Run npm --prefix examples run compose and commit the result.')
  }
} else {
  fs.writeFileSync(path, sdl)
}
