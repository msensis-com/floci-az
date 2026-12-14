package io.floci.az.services.web;

import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.everyItem;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasItems;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;

@QuarkusTest
@DisplayName("App Service: the lookups az functionapp create makes before it creates the app")
class FunctionAppCreateLookupsTest {

    private static final String STACKS = "/providers/Microsoft.Web/functionAppStacks?api-version=2023-12-01";

    @Test
    void theStacksListTheRuntimesFlociAzRunsInTheSpecShape() {
        given().when().get(STACKS).then().statusCode(200)
            .body("value.name", hasItems("dotnet", "node", "python", "java"))
            .body("value.type", everyItem(equalTo("Microsoft.Web/functionAppStacks")))
            .body("value.find { it.name == 'node' }.properties.majorVersions[0].minorVersions[0]"
                + ".stackSettings.linuxRuntimeSettings.runtimeVersion", equalTo("Node|24"))
            .body("value.find { it.name == 'node' }.properties.majorVersions[0].minorVersions[0]"
                + ".stackSettings.linuxRuntimeSettings.appSettingsDictionary.FUNCTIONS_WORKER_RUNTIME", equalTo("node"))
            .body("value.find { it.name == 'dotnet' }.properties.majorVersions[0].minorVersions[0]"
                + ".stackSettings.linuxRuntimeSettings.supportedFunctionsExtensionVersions", hasItem("~4"));
    }

    @Test
    void askingForLinuxLeavesOutWindowsSettingsAndAskingForWindowsLeavesOutPython() {
        given().queryParam("stackOsType", "Linux").when().get(STACKS).then().statusCode(200)
            .body("value.properties.majorVersions.flatten().minorVersions.flatten().stackSettings"
                + ".windowsRuntimeSettings", everyItem(equalTo(null)));
        given().queryParam("stackOsType", "Windows").when().get(STACKS).then().statusCode(200)
            .body("value.name", not(hasItem("python")));
    }

    @Test
    void geoRegionsOfferEveryRegionOfTheCloud() {
        given().when().get("/subscriptions/00000000-0000-0000-0000-000000000001/providers/Microsoft.Web/geoRegions"
                + "?sku=Dynamic&api-version=2023-12-01")
            .then().statusCode(200)
            .body("value.name", hasItems("West Europe", "East US"))
            .body("value[0].type", equalTo("Microsoft.Web/geoRegions"))
            .body("value[0].properties.displayName", notNullValue());
    }
}
