import { runSeedCli } from "./seed";

if (require.main === module) {
  void runSeedCli(process.argv.slice(2), process.env, {
    log: (line) => console.log(line),
    error: (line) => console.error(line),
  }).then((code) => {
    process.exitCode = code;
  });
}
