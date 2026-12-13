'use strict';

const NAME = /^[a-z0-9][a-z0-9_+-]{0,99}$/;
function build(type, params) {
	if (type !== 'recipe' || !params || Object.getPrototypeOf(params) !== Object.prototype
		|| Object.keys(params).length !== 1 || typeof params.name !== 'string' || !NAME.test(params.name))
		throw Error('invalid ConanCenter recipe coordinates');
	return { url: `https://raw.githubusercontent.com/conan-io/conan-center-index/master/recipes/${params.name}/all/conandata.yml` };
}
module.exports = { id: 'conancenter', ttlMs: 4 * 3600000, revalidateTypes: ['recipe'], build };
