package io.floci.az.services.functions;

import io.floci.az.services.functions.PythonAppIndexer.IndexedFunction;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PythonAppIndexerTest {

    @Test
    void readsTheFunctionsTheScriptPrints() {
        List<IndexedFunction> functions = PythonAppIndexer.parse("""
                some import-time print
                FLOCI_INDEX [{"name": "hello", "trigger": "httpTrigger", "route": "hello", \
                "methods": ["GET", "POST"], "authLevel": "anonymous"}, \
                {"name": "nightly", "trigger": "timerTrigger", "route": null, "methods": null, "authLevel": null}]
                """);

        assertEquals(List.of(
                new IndexedFunction("hello", "httpTrigger", "hello", List.of("GET", "POST"), "anonymous"),
                new IndexedFunction("nightly", "timerTrigger", null, null, null)), functions);
        assertTrue(functions.getFirst().isHttp());
    }

    @Test
    void aPythonFailureCarriesItsTraceback() {
        PythonAppIndexer.AppCodeException failure = assertThrows(PythonAppIndexer.AppCodeException.class,
                () -> PythonAppIndexer.parse(
                        "FLOCI_INDEX_ERROR \"Traceback (most recent call last):\\nModuleNotFoundError: x\\n\""));

        assertEquals("Traceback (most recent call last):\nModuleNotFoundError: x", failure.getMessage());
    }

    @Test
    void outputWithoutAResultIsNotTakenForAnEmptyApp() {
        IllegalStateException failure = assertThrows(IllegalStateException.class,
                () -> PythonAppIndexer.parse("exec /usr/bin/python: no such file or directory"));

        assertTrue(failure.getMessage().contains("no such file"));
    }
}
