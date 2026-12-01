import { runMigrateCli } from "./migrate";

if (require.main === module) {
  void runMigrateCli(process.argv.slice(2), process.env, {
    log: (line) => console.log(line),
    error: (line) => console.error(line),
  }).then((code) => {
    process.exitCode = code;
  });
}
