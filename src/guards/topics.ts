// Denied topics are judged by meaning, so a model decides — the project's own model, asked the project's own way.
// The runtime holds no prompt: the project writes how its model is asked and how its answer is read, and passes the
// result here as a classifier. The guard only checks that the answer names a listed topic (or none) and fails closed.
import type { DeniedTopic } from '../contract/index.js';

/** The project's classifier: the id of the denied topic the message falls under, or null. */
export type TopicClassifier = (text: string, topics: readonly DeniedTopic[]) => Promise<string | null>;
