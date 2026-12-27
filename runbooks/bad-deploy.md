# Errors right after a deploy
Symptoms: unhandled exception such as KeyError or TypeError in one service, error rate jumps after a new version.
Cause: a code bug in the new version.
Fix: check the deploy history, then roll back that service to its previous version. A restart does not help.
