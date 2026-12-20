// English passphrase word list: 1309 words, log2(1309) = 10.35 bits per word.
// Hand-picked common English words, spell-checked against the Tesseract OCR (Apache-2.0) and Hunspell en_US dictionaries.
// Part of FrostKey, MIT licensed.

const words: readonly string[] = `
able acid acorn actor adapt admit adult advice aerial afraid agent agree ahead aim air alarm album
alert alien alley allow almond alpha alpine amber amount anchor angel angle animal ankle answer
apple april apron arch arctic arena argue arm armor arrow art artist ash aspen atlas atom attic
audio august aunt autumn avenue avocado awake award axis baby bacon badge bag bake baker balance
balcony ball ballet bamboo banana band bank banner barn barrel basil basket bat bath beach beacon
beam bean bear beard beast beaver bed bee beef beetle bell belt bench berry bicycle big bike bird
birth biscuit bishop black blade blanket blaze blend blink block blond bloom blossom blue blush
board boat body boil bold bolt bone bonus book boot border boss bottle bounce bow bowl box brain
branch brave bread breeze brick bride bridge brief bright bring brisk broad bronze brook broom
brother brown brush bubble bucket buddy budget buffalo build bulb bull bundle bunny burger burst bus
bush busy butter button buzz cabin cable cactus cafe cage cake calm camel camera camp canal candle
candy canoe canvas canyon cape captain car carbon card cargo carpet carrot cart case cash castle cat
catch cattle cave cedar cell cellar cement cereal chain chair chalk champ change chapel charm chart
chase cheap check cheek cheer cheese chef cherry chess chest chick chief child chili chill chimney
chin chip choice chorus cider cinema circle circus citizen city civil clam clap class claw clay
clean clear clerk clever cliff climb clinic clock close cloth cloud clover clown club coach coal
coast coat cobra cocoa coconut code coffee coin cold collar colony color comb comet comic common
compass cook cookie cool copper copy coral core corn corner cosmic cotton couch count country couple
course cousin cover cow cowboy crab craft crane crater crayon cream credit creek crew cricket crisp
crop cross crow crowd crown crumb crush crystal cube cup cupboard curious curl curtain curve cushion
cute cycle daisy dance dark dart dash data dawn day deal dear decade deck deep deer delta denim
depth desert design desk detail dew diamond diary dice diet dinner dish diver dock doctor dog doll
dolphin dome donkey door dot double dough dove down dozen dragon drama draw dream dress drift drill
drink drive drop drum dry duck dune dusk dust eagle ear early earth east easy echo edge eel egg
eight elbow elder elephant elevator elf elk elm ember empty end energy engine enjoy enter equal
error escape essay event exact exit expert extra eye fabric face fact factor fair fairy faith falcon
fall fame family fan fancy farm fast fawn feast feather fence fern ferry festival fiber field fig
film final finger fire first fish fist five flag flame flash flat flavor fleet flight float flock
flood floor flour flower fluid flute foam focus fog folk food foot forest fork fort fossil fox frame
free fresh friday friend frog frost fruit fuel fun funny fur future gadget galaxy game garage garden
garlic gas gate gear gecko gem gentle ghost giant gift ginger giraffe girl give glad glass glide
globe glove glow glue goat gold golf good goose gorilla grace grain grand grape grass gravel gravity
gray great green grid grill grin ground group grove guard guess guest guide guitar gulf gum habit
hair half hall hammer hand happy harbor hard harp harvest hat hawk hay hazel head health heart heat
heavy hedge heel height helmet help hen herb hero heron hidden high hill hint hippo history hobby
hockey hold hole holiday hollow home honey hood hook hope horizon horn horse host hotel hour house
hover hub huge human humble humor hundred hunt hurry husband hut ice icon idea igloo image inch
index indigo ink inner insect island ivory ivy jacket jaguar jam jar jazz jeans jelly jewel job
jockey join joke journey joy judge juice jump jungle junior jury just kangaroo keen keep kettle key
kid kind king kiss kit kitchen kite kitten kiwi knee knife knight knock koala label lace ladder lady
lake lamb lamp land lane laptop large laser late laugh lava lawn layer lazy leaf lean learn leather
lemon lens leopard letter level library light lilac lily lime limit line linen lion lip liquid list
little live lizard llama load lobster local lock lodge logic long loop lotus loud lounge love loyal
lucky lunar lunch lung machine magic magnet maid mail major mango maple marble march margin market
marsh mask mason master match math maze meadow meal medal melody melon member memory mental menu
mercy merit mesh metal meter middle midnight mild milk mill mind mineral minor mint minute mirror
misty mix model modern moment monday money monk monkey month moon moose morning moss motel moth
mother motor mountain mouse mouth movie mud muffin mule muscle museum music mustard myth nail name
napkin narrow nation native nature navy neat neck needle neon nephew nerve nest net new news next
nice niece night ninja noble noise noodle normal north nose note novel number nurse nut oak oasis
object ocean october odd office oil old olive omega onion open opera orange orbit orchard order
organ ostrich otter outer oval oven owl owner oxygen oyster pace pack paddle page paint pair palace
palm panda panel panther paper parade parent park parrot party pasta paste patch path patio pause
peace peach peak peanut pear pearl pebble pen pencil penguin people pepper perfect piano picnic pie
pig pigeon pillow pilot pine pink pioneer pipe pizza place plain planet plant plate play plaza
plenty plum pocket poem poet point polar pole pond pony pool poppy porch port positive potato powder
power praise prince print prism prize proud puddle pulse pump pumpkin puppy purple puzzle pyramid
quail quarter queen quest quick quiet quilt quiz rabbit race radar radio raft rain rainbow raisin
ranch range rapid rare raven ready recipe record red reef relax remote rest rhythm ribbon rice rich
riddle ride ridge right ring ripple river road robin robot rock rocket roof room root rope rose
round route royal ruby rug rule ruler run rural saddle safe sail salad salmon salt sand satin saturn
sauce sausage scale scarf scene school science scout screen sea seal season seat second secret seed
seven shadow shark sharp sheep shelf shell shield shine ship shirt shoe shore short shovel shrimp
shy side signal silent silk silver simple singer siren sister six skate ski skill skirt sky sled
sleep slice slim slow small smart smile smoke snack snail snake snow soap soccer sock soda sofa soft
soil solar solid song sound soup south space spark speed spice spider spike spin spirit splash spoon
sport spot spray spring spruce square squid stable stage stair stamp star start station statue
steady steam steel stem step stick still stone stool storm story stove straw stream street strong
studio sugar suit summer summit sun sunday sunny super surf swamp swan sweet swift swim swing table
tablet tail talent tall tango tank tape target taxi tea teacher team teapot tent term test thank
theory thick thin thread three thumb thunder ticket tide tiger timber time tiny toast today toe
tomato tone tongue tool tooth topic torch tower town toy track trade trail train travel tray
treasure tree trend trick trip trophy truck true trumpet trust truth tulip tuna tunnel turkey turtle
twelve twin type umbrella uncle under unit upper urban useful vacuum valley value vanilla vapor
velvet venus verse vessel video view village violet violin visit vital vivid voice volcano vote
voyage wagon waist walk wall walnut walrus wander warm wash wasp watch water wave wax way wealth
weather web wedding week west whale wheat wheel whistle white wide wife wild willow wind window wine
wing winter wire wise wish witty wizard wolf woman wonder wood wool word work world worm worth wrist
yacht yard year yellow yoga young zebra zero zigzag zinc zipper zone zoo
`.trim().split(/\s+/);

export default words;
