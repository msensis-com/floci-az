import {describe, expect, test} from 'bun:test'
import {AUDIENCES, audienceForPath} from './session'

describe('audienceForPath', () => {
    test('maps each Floci-AZ surface to the audience Azure checks for it', () => {
        expect(audienceForPath('/subscriptions/x/resourceGroups?api-version=1')).toBe(AUDIENCES.arm)
        expect(audienceForPath('/providers/Microsoft.ResourceGraph/resources')).toBe(AUDIENCES.arm)
        expect(audienceForPath('/v1.0/applications')).toBe(AUDIENCES.graph)
        expect(audienceForPath('/myvault-keyvault/secrets')).toBe(AUDIENCES.vault)
        expect(audienceForPath('/devstoreaccount1/container/blob')).toBe(AUDIENCES.storage)
        expect(audienceForPath('/acct-queue/q/messages')).toBe(AUDIENCES.storage)
        expect(audienceForPath('/acct-table/Tables')).toBe(AUDIENCES.storage)
    })

    test('sends the ARM token to a data plane that takes no Entra token of its own', () => {
        expect(audienceForPath('/devstoreaccount1-cosmos/dbs')).toBe(AUDIENCES.arm)
        expect(audienceForPath('/devstoreaccount1-functions/admin/apps')).toBe(AUDIENCES.arm)
        expect(audienceForPath('/x-appconfig/kv')).toBe(AUDIENCES.arm)
    })
})
