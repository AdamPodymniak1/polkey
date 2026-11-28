#pragma once

// Runs the onboard diagnostic suite from the serial CLI.
const int DIAGNOSTIC_SUITE_COUNT = 4;
int runFullSystemDiagnostics();
