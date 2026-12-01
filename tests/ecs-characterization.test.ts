import { registerCharacterization } from "./ecs-characterization-cases";
import { doubleStore } from "./ecs-characterization-fronts";

// One generated test per case × front-end (Transaction, Session); each case
// carries its own @intent/@guards header in ecs-characterization-cases.ts.
registerCharacterization(doubleStore());
